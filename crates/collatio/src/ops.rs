//! `verify(op, input)`: reads the outer input, dispatches on `op`, writes the answer.
//!
//! The outer input is a JSON object `{ "op": "<name>", … }` built by the host. Evidence, trust
//! documents and registries travel inside it as JSON strings and are read again, strictly, by the
//! operation that needs them. The answer is `{"ok":true,…}` or `{"ok":false,"reason":"…"}` in
//! canonical form.

use alloc::string::String;
use alloc::vec::Vec;

use crate::bundle::verify_bundle;
use crate::chain::verify_chain;
use crate::digest::digest_of;
use crate::envelope::parse_envelope;
use crate::jcs::canonical;
use crate::json::{self, Number, Object, Value};
use crate::ledger::merkle::{verify_consistency, verify_inclusion};
use crate::logs::{Body, verify_log_note};
use crate::mandate::{
    GrantContext, MANDATE_CLOSE_1, MANDATE_USE_1, Totals, parse_close, parse_terms, parse_use,
    read_grant, record_digest, verify_app_jwt, verify_close, verify_sigs, verify_use,
};
use crate::map;
use crate::reason::Reason;
use crate::receipt::{Expect, Kind, RECEIPT_1, RECEIPT_APP_1, verify_receipt};
use crate::trust::{PublicKey, document, read_trust};
use crate::webauthn::{WebauthnOk, verify_webauthn1};

/// Inputs above this size are refused before reading (ABI.md).
pub const MAX_INPUT: usize = 4 * 1024 * 1024;

/// Runs one call and returns the answer as UTF-8 JSON.
pub fn run(input: &[u8]) -> Vec<u8> {
    let answer = match call(input) {
        Ok(fields) => answer_ok(fields),
        Err(reason) => answer_refused(reason),
    };
    canonical(&Value::Object(answer)).into_bytes()
}

/// The answer that refuses with `reason` (used by the WebAssembly exports).
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
pub fn refused(reason: Reason) -> Vec<u8> {
    canonical(&Value::Object(answer_refused(reason))).into_bytes()
}

fn call(input: &[u8]) -> Result<Object, Reason> {
    if input.len() > MAX_INPUT {
        return Err(Reason::InputTooLarge);
    }
    let outer = json::parse(input).map_err(|_| Reason::InputMalformed)?;
    let op = outer
        .get("op")
        .and_then(Value::as_str)
        .ok_or(Reason::InputMalformed)?;
    dispatch(op, &outer)
}

fn dispatch(op: &str, outer: &Value) -> Result<Object, Reason> {
    match op {
        "trust" => op_trust(outer),
        "proof" => op_proof(outer),
        "receipt" => op_receipt(outer, Kind::Holder),
        "app_receipt" => op_receipt(outer, Kind::App),
        "ledger_note" => op_ledger_note(outer),
        "inclusion" => op_inclusion(outer),
        "consistency" => op_consistency(outer),
        "mandate_history" => op_mandate_history(outer),
        "mandate_record" => op_mandate_record(outer),
        "chain" => op_chain(outer),
        "bundle" => op_bundle(outer),
        "map_proof" => op_map_proof(outer),
        "map_conflict" => op_map_conflict(outer),
        "map_subtree" => op_map_subtree(outer),
        "map_combine" => op_map_combine(outer),
        "map_root" => op_map_root(outer),
        _ => Err(Reason::UnknownOp),
    }
}

fn obj(members: Vec<(&str, Value)>) -> Object {
    let mut o = Object::default();
    for (k, v) in members {
        o.insert(String::from(k), v);
    }
    o
}

fn int(n: i64) -> Value {
    let raw = alloc::format!("{n}");
    #[allow(clippy::cast_precision_loss)]
    let f = n as f64;
    Value::Number(Number::from_parts(&raw, f))
}

fn uint(n: u64) -> Value {
    int(i64::try_from(n).unwrap_or(i64::MAX))
}

fn strings(items: &[String]) -> Value {
    Value::Array(items.iter().map(|s| Value::from(s.as_str())).collect())
}

fn safe_uint(outer: &Value, key: &str) -> Result<u64, Reason> {
    outer
        .get(key)
        .and_then(Value::as_number)
        .and_then(Number::as_safe_integer)
        .and_then(|n| u64::try_from(n).ok())
        .ok_or(Reason::InputMalformed)
}

fn hash32(v: Option<&Value>) -> Result<[u8; 32], Reason> {
    use base64ct::{Base64, Encoding};
    let s = v.and_then(Value::as_str).ok_or(Reason::InputMalformed)?;
    Base64::decode_vec(s)
        .ok()
        .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
        .ok_or(Reason::InputMalformed)
}

fn hash_list(v: Option<&Value>) -> Result<Vec<[u8; 32]>, Reason> {
    let list = v.and_then(Value::as_array).ok_or(Reason::InputMalformed)?;
    if list.len() > 64 {
        return Err(Reason::InputMalformed);
    }
    list.iter().map(|h| hash32(Some(h))).collect()
}

fn std_b64(bytes: &[u8]) -> Value {
    use base64ct::{Base64, Encoding};
    Value::from(Base64::encode_string(bytes).as_str())
}

fn op_trust(outer: &Value) -> Result<Object, Reason> {
    let t = read_trust(outer.get("trust"))?;
    let keys = t
        .keys
        .iter()
        .map(|k| {
            let alg = match k.key {
                PublicKey::Es256(_) => "ES256",
                PublicKey::Ed25519(_) => "EdDSA",
            };
            Value::Object(obj(alloc::vec![
                ("kid", Value::from(k.kid.as_str())),
                ("slot", Value::from(k.slot.as_str())),
                ("alg", Value::from(alg)),
            ]))
        })
        .collect();
    let logs = t
        .catalog
        .logs
        .iter()
        .map(|(id, kid)| {
            Value::Object(obj(alloc::vec![
                ("id", Value::from(id.as_str())),
                ("kid", Value::from(kid.as_str())),
            ]))
        })
        .collect();
    let catalog = |k: &str| t.catalog.value.get(k).cloned().unwrap_or(Value::Null);
    Ok(obj(alloc::vec![
        ("instance", Value::from(t.nomination.instance_id.as_str())),
        ("sealer", Value::from(t.nomination.sealer_kid.as_str())),
        ("nominated_at", int(t.nomination.iat)),
        ("issued_at", int(t.catalog.issued_at)),
        ("keys", Value::Array(keys)),
        ("logs", Value::Array(logs)),
        ("verifiers", catalog("verifiers")),
        ("revoked", catalog("revoked")),
        ("registries", strings(&t.catalog.registries)),
        ("dimensions", strings(&t.catalog.dimensions)),
    ]))
}

fn proof_fields(ok: &WebauthnOk) -> Vec<(&'static str, Value)> {
    alloc::vec![
        ("origin", Value::from(ok.origin.as_str())),
        ("counter", int(i64::from(ok.counter))),
        ("alg", int(ok.alg)),
        ("backup_eligible", Value::Bool(ok.backup_eligible)),
        ("backed_up", Value::Bool(ok.backed_up)),
    ]
}

fn op_proof(outer: &Value) -> Result<Object, Reason> {
    let envelope = document(outer.get("envelope"))?;
    let proof = document(outer.get("proof"))?;
    let key = document(outer.get("key"))?;
    parse_envelope(&envelope).ok_or(Reason::EnvelopeShape)?;
    let ok = verify_webauthn1(&envelope, &proof, &key).map_err(Reason::from)?;
    Ok(obj(proof_fields(&ok)))
}

fn op_receipt(outer: &Value, kind: Kind) -> Result<Object, Reason> {
    let trust = read_trust(outer.get("trust"))?;
    let evidence = document(outer.get("evidence"))?;
    let holder_proof = match (kind, outer.get("holder_proof")) {
        (Kind::App, Some(p)) => Some(document(Some(p))?),
        (_, None) => None,
        (Kind::Holder, Some(_)) => return Err(Reason::InputMalformed),
    };
    let expect = match outer.get("expect") {
        None => Expect::default(),
        Some(e) => {
            let e = e.as_object().ok_or(Reason::InputMalformed)?;
            let member = |k: &str| match e.get(k) {
                None => Ok(None),
                Some(v) => v.as_str().map(Some).ok_or(Reason::InputMalformed),
            };
            if e.keys()
                .any(|k| !matches!(k, "statement" | "aud" | "signer"))
            {
                return Err(Reason::InputMalformed);
            }
            Expect {
                statement: member("statement")?,
                aud: member("aud")?,
                signer: member("signer")?,
            }
        }
    };
    let v = verify_receipt(&trust, &evidence, kind, holder_proof.as_ref(), &expect)?;
    let accepted = v
        .accepted
        .iter()
        .map(|(kid, at)| {
            Value::Object(obj(alloc::vec![
                ("kid", Value::from(kid.as_str())),
                ("at", int(*at)),
            ]))
        })
        .collect();
    let key_record = match &v.key_record {
        None => Value::Null,
        Some(r) => Value::Object(obj(alloc::vec![
            ("log", Value::from(r.place.log.as_str())),
            ("index", uint(r.place.index)),
            ("origin", Value::from(r.place.origin.as_str())),
            ("leaf_hash", std_b64(&r.place.leaf_hash)),
            ("at", int(r.at)),
        ])),
    };
    let mut fields = alloc::vec![
        (
            "type",
            Value::from(match kind {
                Kind::Holder => RECEIPT_1,
                Kind::App => RECEIPT_APP_1,
            })
        ),
        ("statement", v.statement.clone()),
        ("envelope", v.envelope.clone()),
        (
            "dimension",
            Value::Object(obj(alloc::vec![
                ("digest", Value::from(v.dimension_digest.as_str())),
                ("name", Value::from(v.dimension.name.as_str())),
                ("verifier", Value::from(v.dimension.verifier.as_str())),
                ("registry", Value::from(v.dimension.registry.as_str())),
                ("signer", Value::from(v.dimension.signer.as_str())),
            ])),
        ),
        ("accepted", Value::Array(accepted)),
        (
            "anchor",
            Value::Object(obj(alloc::vec![
                ("log", Value::from(v.anchor.log.as_str())),
                ("index", uint(v.anchor.index)),
                ("origin", Value::from(v.anchor.origin.as_str())),
                ("leaf_hash", std_b64(&v.anchor.leaf_hash)),
            ])),
        ),
    ];
    if kind == Kind::Holder {
        fields.push(("key_record", key_record));
        // The key the proof verified with, so the acceptor can check it is still registered.
        let key = evidence.get("key").cloned().unwrap_or(Value::Null);
        fields.push(("key", key));
    }
    if let Some(p) = &v.proof {
        fields.extend(proof_fields(p));
    }
    Ok(obj(fields))
}

fn op_ledger_note(outer: &Value) -> Result<Object, Reason> {
    let trust = read_trust(outer.get("trust"))?;
    let note = outer
        .get("note")
        .and_then(Value::as_str)
        .ok_or(Reason::InputMalformed)?;
    let v = verify_log_note(&trust, note)?;
    let body = match &v.body {
        Body::Receipt(r) => obj(alloc::vec![
            ("kind", Value::from("receipt")),
            ("origin", Value::from(r.origin.as_str())),
            ("index", uint(r.index)),
            ("leaf_hash", std_b64(&r.leaf_hash)),
        ]),
        Body::Checkpoint(c) => obj(alloc::vec![
            ("kind", Value::from("checkpoint")),
            ("origin", Value::from(c.origin.as_str())),
            ("size", uint(c.size)),
            ("root", std_b64(&c.root)),
            ("time", uint(c.time)),
        ]),
    };
    Ok(obj(alloc::vec![
        ("log", Value::from(v.log.as_str())),
        ("kid", Value::from(v.kid.as_str())),
        ("body", Value::Object(body)),
    ]))
}

fn op_inclusion(outer: &Value) -> Result<Object, Reason> {
    let (index, size) = (safe_uint(outer, "index")?, safe_uint(outer, "size")?);
    let leaf = hash32(outer.get("leaf_hash"))?;
    let root = hash32(outer.get("root"))?;
    let proof = hash_list(outer.get("proof"))?;
    if !verify_inclusion(index, size, &leaf, &proof, &root) {
        return Err(Reason::InclusionProof);
    }
    Ok(Object::default())
}

fn strings_of(v: Option<&Value>) -> Result<Vec<Value>, Reason> {
    v.and_then(Value::as_array)
        .ok_or(Reason::InputMalformed)?
        .iter()
        .map(|s| document(Some(s)))
        .collect()
}

fn op_mandate_history(outer: &Value) -> Result<Object, Reason> {
    let trust = read_trust(outer.get("trust"))?;
    let grant_doc = document(outer.get("grant"))?;
    let kind = match grant_doc.get("type").and_then(Value::as_str) {
        Some(RECEIPT_1) => Kind::Holder,
        Some(RECEIPT_APP_1) => Kind::App,
        _ => return Err(Reason::ReceiptType),
    };
    let receipt = verify_receipt(&trust, &grant_doc, kind, None, &Expect::default())?;
    let grant = read_grant(&receipt.statement).ok_or(Reason::MandateGrant)?;
    let terms_doc = document(outer.get("terms"))?;
    let terms = parse_terms(&terms_doc).ok_or(Reason::MandateTermsShape)?;
    if digest_of(&terms_doc) != grant.terms {
        return Err(Reason::MandateTermsDigest);
    }
    let digest = digest_of(&receipt.envelope);
    let iat = receipt
        .envelope
        .get("iat")
        .and_then(Value::as_number)
        .and_then(Number::as_safe_integer)
        .ok_or(Reason::EnvelopeShape)?;
    let g = GrantContext {
        grant: &grant,
        terms: &terms,
        digest: &digest,
        iat,
    };
    let mut uses = Vec::new();
    for doc in strings_of(outer.get("uses"))? {
        let u = verify_use(&trust, &g, &doc, uses.last())?;
        uses.push(u);
    }
    let close = match outer.get("close") {
        None | Some(Value::Null) => Value::Null,
        Some(c) => {
            let c = verify_close(&trust, &g, &document(Some(c))?, uses.last())?;
            if usize::try_from(c.uses).ok() != Some(uses.len()) {
                return Err(Reason::MandateCloseUses);
            }
            Value::Object(obj(alloc::vec![
                ("reason", Value::from(c.reason.as_str())),
                ("at", int(c.at)),
                ("uses", int(c.uses)),
            ]))
        }
    };
    let totals = |t: &crate::mandate::Totals| {
        let mut f = alloc::vec![("uses", int(t.uses))];
        if let Some(a) = t.amount {
            f.push(("amount", int(a)));
        }
        Value::Object(obj(f))
    };
    let uses = uses
        .iter()
        .map(|u| {
            Value::Object(obj(alloc::vec![
                ("seq", int(u.seq)),
                ("operation", Value::from(u.request.operation.as_str())),
                ("at", int(u.at)),
                ("totals", totals(&u.totals)),
            ]))
        })
        .collect();
    let on_behalf = match &grant.on_behalf {
        None => Value::Null,
        Some((org, domain)) => Value::Object(obj(alloc::vec![
            ("org", Value::from(org.as_str())),
            ("domain", Value::from(domain.as_str())),
        ])),
    };
    Ok(obj(alloc::vec![
        (
            "grant",
            Value::Object(obj(alloc::vec![
                ("type", Value::from(grant.kind)),
                ("mandate", Value::from(grant.mandate.as_str())),
                ("app", Value::from(grant.app.as_str())),
                ("request", Value::from(grant.request.as_str())),
                ("on_behalf", on_behalf),
            ])),
        ),
        ("terms", terms.value.clone()),
        ("uses", Value::Array(uses)),
        ("close", close),
    ]))
}

fn totals_value(t: &Totals) -> Value {
    let mut f = alloc::vec![("uses", int(t.uses))];
    if let Some(a) = t.amount {
        f.push(("amount", int(a)));
    }
    Value::Object(obj(f))
}

/// One use or close record on its own: its shape, Clavis's signature and, for a use with `app`,
/// the App's JWT. The chain and the scope need the grant and the other records (`mandate_history`).
fn op_mandate_record(outer: &Value) -> Result<Object, Reason> {
    let trust = read_trust(outer.get("trust"))?;
    let doc = document(outer.get("record"))?;
    let app = match outer.get("app") {
        None | Some(Value::Null) => None,
        Some(a) => Some(a.as_str().ok_or(Reason::InputMalformed)?),
    };
    let digest = record_digest(&doc);
    match doc.get("type").and_then(Value::as_str) {
        Some(MANDATE_USE_1) => {
            let u = parse_use(&doc).ok_or(Reason::MandateUseShape)?;
            if !verify_sigs(&trust, &doc) {
                return Err(Reason::MandateAttestSignature);
            }
            if let Some(app) = app {
                verify_app_jwt(&u.jwt, &u.key, app, &u.request, u.at)?;
            }
            let use_id = u
                .request
                .value
                .get("use")
                .cloned()
                .ok_or(Reason::MandateUseShape)?;
            Ok(obj(alloc::vec![
                ("type", Value::from(MANDATE_USE_1)),
                ("digest", Value::from(digest.as_str())),
                ("grant", Value::from(u.grant.as_str())),
                ("mandate", Value::from(u.request.mandate.as_str())),
                ("seq", int(u.seq)),
                ("use", use_id),
                ("operation", Value::from(u.request.operation.as_str())),
                ("request", Value::from(digest_of(&u.request.value).as_str())),
                ("jwt", Value::from(u.jwt.as_str())),
                ("at", int(u.at)),
                ("totals", totals_value(&u.totals)),
            ]))
        }
        Some(MANDATE_CLOSE_1) => {
            let c = parse_close(&doc).ok_or(Reason::MandateCloseShape)?;
            if !verify_sigs(&trust, &doc) {
                return Err(Reason::MandateAttestSignature);
            }
            Ok(obj(alloc::vec![
                ("type", Value::from(MANDATE_CLOSE_1)),
                ("digest", Value::from(digest.as_str())),
                ("grant", Value::from(c.grant.as_str())),
                ("mandate", Value::from(c.mandate.as_str())),
                ("reason", Value::from(c.reason.as_str())),
                ("uses", int(c.uses)),
                (
                    "last",
                    c.last.as_deref().map_or(Value::Null, Value::from),
                ),
                ("at", int(c.at)),
            ]))
        }
        _ => Err(Reason::MandateRecordType),
    }
}

fn op_chain(outer: &Value) -> Result<Object, Reason> {
    let trust = read_trust(outer.get("trust"))?;
    let events = strings_of(outer.get("events"))?;
    let from = match outer.get("from") {
        None | Some(Value::Null) => None,
        Some(f) => Some(f.as_str().ok_or(Reason::InputMalformed)?),
    };
    let mut contents = Vec::new();
    if let Some(list) = outer.get("contents") {
        for c in list.as_array().ok_or(Reason::InputMalformed)? {
            let seq = c
                .get("seq")
                .and_then(Value::as_number)
                .and_then(Number::as_safe_integer)
                .ok_or(Reason::InputMalformed)?;
            contents.push((seq, document(c.get("content"))?));
        }
    }
    let snapshot = match outer.get("snapshot") {
        None | Some(Value::Null) => None,
        Some(s) => Some(document(Some(s))?),
    };
    let ok = verify_chain(&trust, &events, from, &contents, snapshot.as_ref())?;
    let opened = ok
        .opened
        .iter()
        .map(|o| {
            Value::Object(obj(alloc::vec![
                ("seq", int(o.seq)),
                ("change", Value::from(o.change.as_str())),
                ("at", int(o.at)),
            ]))
        })
        .collect();
    Ok(obj(alloc::vec![
        ("actor", Value::from(ok.actor.as_str())),
        ("first", int(ok.first)),
        ("last", int(ok.last)),
        ("head", Value::from(ok.head.as_str())),
        ("opened", Value::Array(opened)),
        ("snapshot", ok.snapshot.map_or(Value::Null, int)),
    ]))
}

fn op_bundle(outer: &Value) -> Result<Object, Reason> {
    let trust = read_trust(outer.get("trust"))?;
    let ok = verify_bundle(&trust, &document(outer.get("evidence"))?)?;
    let anchor = match &ok.anchor {
        None => Value::Null,
        Some(a) => Value::Object(obj(alloc::vec![
            ("anchored_by", uint(a.anchored_by)),
            ("tsa", uint(u64::try_from(a.tsa).unwrap_or(u64::MAX))),
        ])),
    };
    Ok(obj(alloc::vec![
        ("log", Value::from(ok.log.as_str())),
        ("index", uint(ok.index)),
        ("committed_by", uint(ok.committed_by)),
        ("opening", Value::Bool(ok.opening)),
        ("anchor", anchor),
    ]))
}

fn sub_answer(sub: &map::Sub) -> Vec<(&'static str, Value)> {
    alloc::vec![
        ("kind", Value::from(sub.kind.as_str())),
        ("hash", Value::from(map::b64(&sub.hash).as_str())),
        ("count", uint(sub.count)),
    ]
}

/// One key under one root of an organisation's map, and what it says at the time asked about.
fn op_map_proof(outer: &Value) -> Result<Object, Reason> {
    let trust = read_trust(outer.get("trust"))?;
    let at = match outer.get("at") {
        None => None,
        Some(v) => Some(
            v.as_number()
                .and_then(Number::as_safe_integer)
                .ok_or(Reason::InputMalformed)?,
        ),
    };
    let ok = map::verify_proof(&trust, &document(outer.get("evidence"))?, at)?;
    if let Some(expected) = outer.get("expect_id") {
        let id = map::parse_id(expected).ok_or(Reason::MapId)?;
        if id.key != ok.id.key {
            return Err(Reason::MapScope);
        }
    }
    let side = &ok.at;
    let value = side
        .found
        .as_ref()
        .and_then(|(_, v)| v.clone())
        .unwrap_or(Value::Null);
    let mut members = alloc::vec![
        ("log", Value::from(ok.id.log.as_str())),
        ("map", Value::from(ok.id.map.as_str())),
        ("key", Value::from(map::b64(&ok.id.key).as_str())),
        ("seq", int(side.root.seq)),
        ("as_of", int(side.root.as_of)),
        ("committed_by", uint(side.committed_by)),
        ("anchored_by", side.anchored_by.map_or(Value::Null, uint)),
        ("present", Value::Bool(!matches!(value, Value::Null))),
        ("value", value),
    ];
    if let Some((erased, swept)) = ok.removed_since {
        members.push(("erased_since", int(erased)));
        members.push(("swept_since", int(swept)));
    }
    if let Some(r) = &ok.reading {
        members.push(("state", Value::from(r.state.as_str())));
        if let Some(t) = &r.thread {
            members.push(("thread", Value::from(t.as_str())));
        }
        if let Some(d) = &r.decision {
            members.push(("decision", Value::from(d.as_str())));
        }
    }
    Ok(obj(members))
}

/// Two proofs of one map against each other: the rule they break, if any.
fn op_map_conflict(outer: &Value) -> Result<Object, Reason> {
    let trust = read_trust(outer.get("trust"))?;
    let between = match outer.get("between") {
        None => Vec::new(),
        Some(v) => v.as_array().ok_or(Reason::InputMalformed)?.to_vec(),
    };
    let ok = map::verify_conflict(
        &trust,
        &document(outer.get("first"))?,
        &document(outer.get("second"))?,
        &between,
    )?;
    Ok(obj(alloc::vec![
        ("consistent", Value::Bool(ok.rule.is_none())),
        (
            "rule",
            ok.rule.map_or(Value::Null, |r| Value::from(r.as_str()))
        ),
        ("restored", Value::Bool(ok.restored)),
    ]))
}

/// The canonical subtree of one prefix's leaves, with the leaves it verified.
fn op_map_subtree(outer: &Value) -> Result<Object, Reason> {
    let prefix = outer
        .get("prefix")
        .and_then(Value::as_str)
        .ok_or(Reason::InputMalformed)?;
    let leaves = outer
        .get("leaves")
        .and_then(Value::as_array)
        .ok_or(Reason::InputMalformed)?;
    let ok = map::verify_subtree(prefix, leaves)?;
    let verified: Vec<Value> = ok
        .leaves
        .iter()
        .map(|l| {
            let mut members = alloc::vec![("id", l.id.clone()), ("value", l.value.clone())];
            if let Some(index) = &l.index {
                members.push(("index", index.clone()));
            }
            Value::Object(obj(members))
        })
        .collect();
    let mut members = sub_answer(&ok.sub);
    let owner = ok.owner.as_ref();
    members.push(("log", owner.map_or(Value::Null, |(log, _)| Value::from(log.as_str()))));
    members.push(("map", owner.map_or(Value::Null, |(_, map)| Value::from(map.as_str()))));
    members.push(("leaves", Value::Array(verified)));
    Ok(obj(members))
}

/// The common parent of 2, 4, … or 256 sibling subtrees.
fn op_map_combine(outer: &Value) -> Result<Object, Reason> {
    let children = outer
        .get("children")
        .and_then(Value::as_array)
        .ok_or(Reason::InputMalformed)?;
    Ok(obj(sub_answer(&map::combine(children)?)))
}

/// A root and the heads leaf that lists it, against the whole map folded by `map_subtree` and
/// `map_combine`.
fn op_map_root(outer: &Value) -> Result<Object, Reason> {
    let trust = read_trust(outer.get("trust"))?;
    let whole = outer
        .get("subtree")
        .and_then(map::parse_sub)
        .ok_or(Reason::InputMalformed)?;
    let side = map::verify_root(&trust, &document(outer.get("evidence"))?, &whole)?;
    let members = alloc::vec![
        ("log", Value::from(side.log.as_str())),
        ("map", Value::from(side.root.map.as_str())),
        ("seq", int(side.root.seq)),
        ("as_of", int(side.root.as_of)),
        ("committed_by", uint(side.committed_by)),
        ("anchored_by", side.anchored_by.map_or(Value::Null, uint)),
        ("erased_total", int(side.root.erased_total)),
        ("swept_total", int(side.root.swept_total)),
        ("count", uint(whole.count)),
    ];
    Ok(obj(members))
}

fn op_consistency(outer: &Value) -> Result<Object, Reason> {
    let (first, second) = (safe_uint(outer, "first")?, safe_uint(outer, "second")?);
    let first_root = hash32(outer.get("first_root"))?;
    let second_root = hash32(outer.get("second_root"))?;
    let proof = hash_list(outer.get("proof"))?;
    if !verify_consistency(first, second, &first_root, &second_root, &proof) {
        return Err(Reason::ConsistencyProof);
    }
    Ok(Object::default())
}

fn answer_ok(fields: Object) -> Object {
    let mut out = Object::default();
    out.insert(String::from("ok"), Value::Bool(true));
    for (k, v) in fields.iter() {
        out.insert(String::from(k), v.clone());
    }
    out
}

fn answer_refused(reason: Reason) -> Object {
    let mut out = Object::default();
    out.insert(String::from("ok"), Value::Bool(false));
    out.insert(String::from("reason"), Value::from(reason.as_str()));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer(input: &[u8]) -> String {
        String::from_utf8(run(input)).unwrap()
    }

    #[test]
    fn outer_input() {
        assert_eq!(
            answer(br#"{"op":"nope"}"#),
            r#"{"ok":false,"reason":"unknown_op"}"#
        );
        assert_eq!(answer(b"[]"), r#"{"ok":false,"reason":"input_malformed"}"#);
        assert_eq!(
            answer(br#"{"op":1}"#),
            r#"{"ok":false,"reason":"input_malformed"}"#
        );
        assert_eq!(
            answer(br#"{"op":"a","op":"b"}"#),
            r#"{"ok":false,"reason":"input_malformed"}"#
        );
        let big = vec![b' '; MAX_INPUT + 1];
        assert_eq!(answer(&big), r#"{"ok":false,"reason":"input_too_large"}"#);
    }
}
