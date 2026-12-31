//! La voie d'écriture gouvernée, au harnais Rust : la file des propositions sous ses contrôles —
//! schéma canonique versionné jamais réparé, signature à la clé inscrite, agent inconnu ou révoqué,
//! types, flux et bornes de charge, rejeu par numéro et par aléa (l'état perdu, la file se souvient),
//! quotas horaires et borne de la file, journal des appels borné qui ferme la file, contresignature et
//! refus du porteur, recueil au journal signé, état coupé dit et rené. Miroir des vingt épreuves Python
//! (`triade/tests/test_mcp_write.py`), écrit pour que la passe de mutation de `proposals.rs` et de
//! `mcp.rs` lise un verdict et non un silence.
//!
//! The governed write route, in the Rust harness: the proposals queue under its controls — a versioned
//! canonical schema never repaired, the signature at the registered key, an unknown or revoked agent,
//! types, streams and payload bounds, replay by sequence and by nonce (the state lost, the queue
//! remembers), hourly quotas and the queue's bound, a bounded call log that closes the queue, the
//! holder's countersignature and refusal, the gathering into the signed journal, a cut state told and
//! reborn. A mirror of the twenty Python trials, written so that the mutation pass over `proposals.rs`
//! and `mcp.rs` reads a verdict and not a silence.

use std::collections::BTreeSet;
use std::fs::{read_dir, OpenOptions};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use triade_rs::json::{parse_json, Value};
use triade_rs::mcp::Server;
use triade_rs::primitives::ed25519_publickey;
use triade_rs::proposals as pr;
use triade_rs::write::Journal;

const HEX: &str = "00000000000000000000000000000000";
const T0: i64 = 1_800_000_000;
const MODERN: &str = r#"{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}"#;

fn obj(pairs: &[(&str, Value)]) -> Value {
    Value::Obj(pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect())
}

fn tmp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("triade-rs-proposals-{}-{}-{}", tag, std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Une copie où la paire `k` vaut `v` · a copy where pair `k` holds `v`.
fn with(p: &Value, k: &str, v: Value) -> Value {
    let Value::Obj(pairs) = p else { return p.clone() };
    Value::Obj(pairs.iter().map(|(kk, vv)| if kk == k { (kk.clone(), v.clone()) } else { (kk.clone(), vv.clone()) }).collect())
}

/// Une copie où la paire `k` s'ajoute · a copy where pair `k` is added.
fn plus(p: &Value, k: &str, v: Value) -> Value {
    let Value::Obj(pairs) = p else { return p.clone() };
    let mut out = pairs.clone();
    out.push((k.to_string(), v));
    Value::Obj(out)
}

/// Une copie sans la paire `k` · a copy without pair `k`.
fn without(p: &Value, k: &str) -> Value {
    let Value::Obj(pairs) = p else { return p.clone() };
    Value::Obj(pairs.iter().filter(|(kk, _)| kk != k).cloned().collect())
}

/// Un dossier, un domicile, une file, une clé · a folder, a home, a queue, a key.
struct Bench {
    root: PathBuf,
    home: PathBuf,
    pdir: PathBuf,
    seed: [u8; 32],
    pub_hex: String,
}

impl Bench {
    fn new(tag: &str) -> Bench {
        let root = tmp(tag);
        let home = root.join("home");
        let pdir = root.join("queue");
        let mut j = Journal::open(&home).unwrap();
        j.lock().unwrap();
        j.append("act", obj(&[("n", Value::Int(1))]), "system", None).unwrap();
        j.unlock();
        assert!(triade_rs::journal::verify_home(&home).unwrap().ok);
        pr::found(&pdir).unwrap();
        let kpath = root.join("k.seed");
        let pub_hex = pr::keygen(&kpath).unwrap();
        let seed = pr::read_key(&kpath).unwrap();
        Bench { root, home, pdir, seed, pub_hex }
    }

    fn agent(&self, name: &str) -> String {
        format!("{}_{}", name, std::process::id())
    }

    fn register(&self, agent: &str) {
        pr::register(&self.pdir, agent, &self.pub_hex, None, None, pr::QUOTA_ENTRIES_PER_HOUR, pr::QUOTA_BYTES_PER_HOUR, pr::QUOTA_MAX_PAYLOAD, true).unwrap();
    }

    fn signed(&self, agent: &str, seq: i64, payload: Value) -> Value {
        pr::sign(&self.seed, agent, seq, "act", payload, "system", None).unwrap()
    }

    fn pending(&self) -> Vec<String> {
        let mut names: Vec<String> = read_dir(self.pdir.join(pr::PENDING)).unwrap().flatten().map(|e| e.file_name().to_string_lossy().to_string()).collect();
        names.sort();
        names
    }

    fn calls(&self) -> Vec<Value> {
        pr::read_calls(&self.pdir)
    }

    /// Les raisons tracées — `ok` pour un appel accepté · the traced reasons — `ok` for an accepted call.
    fn reasons(&self) -> Vec<String> {
        self.calls().iter().map(|c| c.get("reason").and_then(|r| r.as_str()).unwrap_or("ok").to_string()).collect()
    }

    fn journal(&self) -> Journal {
        let mut j = Journal::open(&self.home).unwrap();
        j.lock().unwrap();
        j
    }

    fn state(&self) -> Value {
        parse_json(&std::fs::read_to_string(self.pdir.join(pr::STATE)).unwrap()).unwrap()
    }
}

impl Drop for Bench {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn meta(method: &str, id: i64, params: Value) -> Value {
    let mut pairs = match params { Value::Obj(p) => p, _ => Vec::new() };
    pairs.push(("_meta".into(), parse_json(MODERN).unwrap()));
    obj(&[("jsonrpc", Value::Str("2.0".into())), ("id", Value::Int(id)), ("method", Value::Str(method.into())), ("params", Value::Obj(pairs))])
}

/// La réponse d'une requête — une faute de protocole est une panne de l'épreuve · a request's answer — a protocol fault is the trial's own failure.
fn answered(r: Result<Option<Value>, triade_rs::mcp::Rpc>) -> Value {
    match r {
        Ok(Some(v)) => v,
        Ok(None) => panic!("une réponse est attendue · an answer is expected"),
        Err(e) => panic!("faute de protocole · protocol fault {}: {}", e.code, e.message),
    }
}

fn tools_of(server: &mut Server) -> Vec<Value> {
    let r = answered(server.handle(&meta("tools/list", 1, Value::Obj(vec![]))));
    match r.get("result").and_then(|r| r.get("tools")) { Some(Value::Arr(t)) => t.clone(), _ => panic!("tools · outils") }
}

fn call(server: &mut Server, name: &str, args: Value) -> (Value, bool) {
    let params = obj(&[("name", Value::Str(name.into())), ("arguments", args)]);
    let r = answered(server.handle(&meta("tools/call", 2, params)));
    let result = r.get("result").unwrap();
    (result.get("structuredContent").cloned().unwrap_or(Value::Null), result.get("isError") == Some(&Value::Bool(true)))
}

fn str_of(v: &Value, k: &str) -> String {
    v.get(k).and_then(|x| x.as_str()).unwrap_or_default().to_string()
}

fn arr_len(v: &Value) -> Option<usize> {
    match v { Value::Arr(a) => Some(a.len()), _ => None }
}

// ------------------------------------------------------------------------------------------ la voie, fermée ou ouverte
#[test]
fn the_route_is_closed_by_default_and_the_tool_is_neither_listed_nor_served() {
    let b = Bench::new("closed");
    let mut closed = Server::new(&b.home, "en", None).unwrap();
    let tools = tools_of(&mut closed);
    assert_eq!(tools.len(), 8);
    assert!(tools.iter().all(|t| t.get("name").and_then(|n| n.as_str()) != Some(triade_rs::mcp::ENTRY_PROPOSE)));
    let (c, err) = call(&mut closed, "entry_propose", obj(&[("proposal", obj(&[]))]));
    assert!(err);
    assert_eq!(str_of(&c, "reason"), "route_closed");
    assert_eq!(c.get("journal_written"), Some(&Value::Bool(false)));
    assert!(b.pending().is_empty());
    assert!(b.calls().is_empty());                          // sans dossier, nulle trace n'est possible · no directory, no trace possible
    let discover = answered(closed.handle(&meta("server/discover", 3, Value::Obj(vec![]))));
    let ins = str_of(discover.get("result").unwrap(), "instructions");
    assert!(ins.contains("READ-ONLY over the journal") && !ins.contains("OPEN"), "{}", ins);
}

#[test]
fn a_directory_not_founded_or_not_0700_is_refused_at_launch() {
    let b = Bench::new("dir");
    let nowhere = b.root.join("nowhere");
    assert_eq!(pr::check_dir(&nowhere).unwrap_err().reason, "no_proposals_dir");
    assert!(Server::new(&b.home, "en", Some(&nowhere)).is_err());
    assert!(!nowhere.exists());                             // le lancement ne fonde jamais le dossier · the launch never founds the directory
    std::fs::set_permissions(&b.pdir, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(pr::check_dir(&b.pdir).unwrap_err().reason, "bad_mode");
    assert!(Server::new(&b.home, "en", Some(&b.pdir)).is_err());
    std::fs::set_permissions(&b.pdir, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::remove_dir(b.pdir.join(pr::DONE)).unwrap();
    assert_eq!(pr::check_dir(&b.pdir).unwrap_err().reason, "no_proposals_dir");
    pr::found(&b.pdir).unwrap();                            // le geste du porteur refonde, et seulement lui · the holder's gesture re-founds, and it alone
    assert!(pr::check_dir(&b.pdir).is_ok());
    assert_eq!(std::fs::metadata(&b.pdir.join(pr::DONE)).unwrap().permissions().mode() & 0o777, 0o700);
}

#[test]
fn the_open_route_lists_the_ninth_tool_and_refuses_unknown_arguments() {
    let b = Bench::new("open");
    let mut srv = Server::new(&b.home, "en", Some(&b.pdir)).unwrap();
    let tools = tools_of(&mut srv);
    assert_eq!(tools.len(), 9);
    let last = tools.last().unwrap();
    assert_eq!(str_of(last, "name"), "entry_propose");
    assert_eq!(last.get("annotations").and_then(|a| a.get("readOnlyHint")), Some(&Value::Bool(false)));
    let discover = answered(srv.handle(&meta("server/discover", 3, Value::Obj(vec![]))));
    let ins = str_of(discover.get("result").unwrap(), "instructions");
    assert!(ins.contains("READ-ONLY over the journal") && ins.contains("governed write route is OPEN") && ins.contains("entry_propose"), "{}", ins);
    let (c, err) = call(&mut srv, "entry_propose", obj(&[("proposal", obj(&[])), ("home", Value::Str("/elsewhere".into()))]));
    assert!(err);
    assert!(str_of(&c, "error").contains("unknown argument"), "{:?}", c);
    let (c, err) = call(&mut srv, "entry_propose", obj(&[]));
    assert!(err);
    assert!(str_of(&c, "error").contains("missing required"), "{:?}", c);
    let (c, err) = call(&mut srv, "entry_propose", obj(&[("proposal", Value::Arr(vec![]))]));
    assert!(err);
    assert_eq!(str_of(&c, "reason"), "bad_schema");
}

// ------------------------------------------------------------------------------------------ l'entrée en file
#[test]
fn a_signed_proposal_enters_the_queue_never_the_journal() {
    let b = Bench::new("intake");
    let agent = b.agent("a");
    b.register(&agent);
    let (head_before, _) = triade_rs::journal::head(&b.home).unwrap();
    let p = b.signed(&agent, 1, obj(&[("acte", Value::Str("lu".into()))]));
    let mut q = pr::Queue::new(&b.pdir);
    let c = q.intake(&p, T0).unwrap();
    assert_eq!(c.get("ok"), Some(&Value::Bool(true)));
    assert_eq!(str_of(&c, "id"), pr::proposal_id(&p).unwrap());
    assert_eq!(str_of(&c, "agent"), agent);
    assert_eq!(c.get("seq").and_then(|v| v.as_int()), Some(1));
    assert_eq!(str_of(&c, "type"), "act");
    assert_eq!(str_of(&c, "stream"), "system");
    assert_eq!(c.get("journal_written"), Some(&Value::Bool(false)));
    assert_eq!(c.get("pending").and_then(|v| v.as_int()), Some(1));
    let path = b.pdir.join(pr::PENDING).join(format!("{}.json", str_of(&c, "id")));
    assert_eq!(std::fs::read(&path).unwrap(), pr::canonical(&p).as_bytes());   // la forme canonique, au byte · the canonical form, to the byte
    assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    let st = b.state();
    let a = st.get("agents").and_then(|x| x.get(&agent)).expect("l'agent est à l'état · the agent is in the state");
    assert_eq!(a.get("last_seq").and_then(|v| v.as_int()), Some(1));
    assert_eq!(a.get("nonces"), Some(&Value::Arr(vec![Value::Str(str_of(&p, "nonce"))])));
    assert_eq!(b.reasons(), ["ok"]);
    assert_eq!(b.calls()[0].get("id"), c.get("id"));
    assert_eq!(b.calls()[0].get("accepted"), Some(&Value::Bool(true)));
    assert_eq!(triade_rs::journal::head(&b.home).unwrap().0, head_before);   // rien au journal signé · nothing in the signed journal
    assert_eq!(q.pending_stats().0, 1);
    // une seconde entre : le compte rendu dit la file, non une constante · a second one enters: the report tells the queue, not a constant
    let c2 = q.intake(&b.signed(&agent, 2, obj(&[("acte", Value::Str("deux".into()))])), T0).unwrap();
    assert_eq!(c2.get("pending").and_then(|v| v.as_int()), Some(2));
    let bytes: u64 = std::fs::read_dir(b.pdir.join(pr::PENDING)).unwrap().flatten().map(|e| std::fs::metadata(e.path()).unwrap().len()).sum();
    assert_eq!(q.pending_stats(), (2, bytes));
}

#[test]
fn the_schema_is_pinned_canonical_and_never_repaired() {
    let b = Bench::new("schema");
    let agent = b.agent("s");
    b.register(&agent);
    let good = b.signed(&agent, 1, obj(&[("n", Value::Int(1))]));
    let cases: Vec<(Value, &str)> = vec![
        (with(&good, "schema", Value::Str("triade/proposal/v2".into())), "bad_schema"),
        (without(&good, "nonce"), "bad_schema"),
        (plus(&good, "extra", Value::Int(1)), "bad_schema"),
        (with(&good, "agent", Value::Str("bad agent!".into())), "bad_schema"),
        (with(&good, "agent", Value::Str("x".repeat(65))), "bad_schema"),
        (with(&good, "seq", Value::Int(0)), "bad_schema"),
        (with(&good, "seq", Value::Int(-1)), "bad_schema"),
        (with(&good, "seq", Value::Int(pr::MAX_SEQ + 1)), "bad_schema"),
        (with(&good, "seq", Value::Bool(true)), "bad_schema"),
        (with(&good, "seq", Value::Str("1".into())), "bad_schema"),
        (with(&good, "nonce", Value::Str("ABCDEF0123456789abcdef0123456789".into())), "bad_schema"),
        (with(&good, "nonce", Value::Str(HEX.to_string() + "0")), "bad_schema"),
        (with(&good, "type", Value::Str("un type".into())), "bad_schema"),
        (with(&good, "stream", Value::Str(".leading".into())), "bad_schema"),
        (with(&good, "sig", Value::Str("zz".repeat(64))), "bad_schema"),
        (with(&good, "sig", Value::Str("00".repeat(63))), "bad_schema"),
        (with(&good, "payload", Value::Arr(vec![])), "bad_schema"),
        (with(&good, "payload", Value::Null), "bad_schema"),
        (without(&plus(&good, "extra", Value::Int(1)), "nonce"), "bad_schema:fields"),   // huit champs, l'un mauvais · eight fields, one wrong
        (with(&good, "payload", Value::Int(1 << 60)), "bad_schema"),
        (with(&good, "payload", obj(&[("big", Value::Int(1_i64 << 60))])), "not_canonical"),
        (with(&good, "payload", obj(&[("nested", obj(&[("small", Value::Int(1)), ("big", Value::Int(-((1_i64 << 53) - 1) - 1))]))])), "not_canonical"),
        (with(&good, "payload", obj(&[("list", Value::Arr(vec![Value::Int(1), Value::Int(1_i64 << 53)]))])), "not_canonical"),   // un entier hors I-JSON niché dans un tableau · an integer beyond I-JSON nested in an array
    ];
    let mut q = pr::Queue::new(&b.pdir);
    for (i, (p, reason)) in cases.iter().enumerate() {
        let r = q.intake(p, T0);
        let e = r.unwrap_err_or_else(&format!("case {} · {} · {}", i, reason, canonical_of(p)));
        let (want, detail) = match reason.split_once(':') { Some((r, d)) => (r, Some(d)), None => (*reason, None) };
        assert_eq!(e.reason, want, "{} · {}", canonical_of(p), e.sentence());
        if let Some(d) = detail {
            assert!(e.detail.starts_with(d), "{} · {}", canonical_of(p), e.sentence());   // le refus nomme la faute, non un champ qui manque · the refusal names the fault, not a field that happens to be missing
        }
        assert!(e.detail.contains("2^53") || want == "bad_schema", "{}", e.sentence());
    }
    for bad in [Value::Str("a string".into()), Value::Int(7), Value::Null, Value::Arr(vec![])] {
        let e = q.intake(&bad, T0).unwrap_err();
        assert_eq!(e.reason, "bad_schema", "{:?}", bad);
    }
    assert!(b.pending().is_empty());                         // rien n'entra, rien ne se répare · nothing entered, nothing repaired
    // la borne même passe, signée · the very bound passes, signed
    let edge = pr::sign(&b.seed, &agent, 1, "act", obj(&[("edge", Value::Int((1_i64 << 53) - 1)), ("list", Value::Arr(vec![Value::Int(-((1_i64 << 53) - 1))]))]), "system", None).unwrap();
    let c = q.intake(&edge, T0).unwrap();
    assert_eq!(c.get("ok"), Some(&Value::Bool(true)));
    assert_eq!(b.pending().len(), 1);                       // la borne même passe · the very bound passes
    assert_eq!(b.calls().len(), cases.len() + 4 + 1);
    let set: BTreeSet<String> = b.reasons().into_iter().collect();
    assert_eq!(set, ["bad_schema".to_string(), "not_canonical".to_string(), "ok".to_string()].into_iter().collect());
    // une proposition sans agent valide ne trace aucun agent · a proposal without a valid agent traces no agent
    assert_eq!(b.calls().iter().filter(|c| c.get("agent") == Some(&Value::Null)).count(), 4 + 2);
    // la forme hors I-JSON se refuse au signataire même · the form outside I-JSON refuses at the signer's own
    assert!(pr::sign(&b.seed, &agent, 1, "act", obj(&[("big", Value::Int(1_i64 << 60))]), "system", None).is_err());
    assert!(pr::sign(&b.seed, &agent, 0, "act", obj(&[]), "system", None).is_err());
    // le fichier du schéma dit ce que le validateur épingle · the schema file says what the validator pins
    let schema: Value = parse_json(&std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("triade").join("triade").join("proposal-schema-v1.json")).unwrap()).unwrap();
    assert_eq!(str_of(&schema, "$id"), pr::SCHEMA);
    assert_eq!(schema.get("required"), Some(&Value::Arr(pr::KEYS.iter().map(|k| Value::Str((*k).into())).collect())));
    assert_eq!(schema.get("properties").and_then(|p| p.get("seq")).and_then(|s| s.get("maximum")), Some(&Value::Int(pr::MAX_SEQ)));
    assert_eq!(schema.get("properties").and_then(|p| p.get("nonce")).and_then(|s| s.get("pattern")).and_then(|v| v.as_str()), Some("^[0-9a-f]{32}$"));
    assert_eq!(pr::signed_text(&good).unwrap(), triade_rs::json::canonical_json(&Value::Obj(pr::SIGNED.iter().map(|k| ((*k).to_string(), good.get(*k).unwrap().clone())).collect())));
}

fn canonical_of(v: &Value) -> String {
    triade_rs::json::canonical_json(v)
}

// ------------------------------------------------------------------------------------------ A1 — l'entrée forgée · the forged entry
#[test]
fn a_forged_signature_an_unknown_or_revoked_agent_is_refused() {
    let b = Bench::new("a1");
    let agent = b.agent("a1");
    b.register(&agent);
    let other = b.root.join("other.seed");
    let other_pub = pr::keygen(&other).unwrap();
    let other_seed = pr::read_key(&other).unwrap();
    let good = b.signed(&agent, 1, obj(&[("x", Value::Int(1))]));
    let mut q = pr::Queue::new(&b.pdir);
    assert!(q.intake(&good, T0).is_ok());
    let forged = with(&with(&good, "seq", Value::Int(2)), "payload", obj(&[("x", Value::Int(2))]));   // la charge changea sous la signature · the payload changed under the signature
    assert_eq!(q.intake(&forged, T0).unwrap_err().reason, "bad_signature");
    let foreign = pr::sign(&other_seed, &agent, 3, "act", obj(&[("x", Value::Int(3))]), "system", None).unwrap();
    assert_eq!(q.intake(&foreign, T0).unwrap_err().reason, "bad_signature");
    let ghost = pr::sign(&b.seed, "ghost", 1, "act", obj(&[]), "system", None).unwrap();
    assert_eq!(q.intake(&ghost, T0).unwrap_err().reason, "unknown_agent");
    assert_eq!(b.pending().len(), 1);
    assert_eq!(b.reasons(), ["ok", "bad_signature", "bad_signature", "unknown_agent"]);
    pr::revoke(&b.pdir, &agent, "test").unwrap();
    let e = q.intake(&b.signed(&agent, 2, obj(&[("y", Value::Int(1))])), T0).unwrap_err();
    assert_eq!(e.reason, "revoked");
    assert!(e.sentence().contains("revoked at"));
    assert_eq!(b.pending().len(), 1);
    // une proposition révoquée reste en file, se refuse à la contresignature · a revoked agent's proposal stays queued, refuses the countersignature
    let pid = pr::proposal_id(&good).unwrap();
    let listed: Vec<Value> = pr::list_pending(&b.pdir).unwrap().into_iter().filter(|x| str_of(x, "id") == pid).collect();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].get("valid"), Some(&Value::Bool(false)));
    let mut j = b.journal();
    assert_eq!(pr::accept(&mut j, &b.pdir, &pid).unwrap_err().reason, "refused");
    j.unlock();
    // réinscrite, la clé neuve seule passe · registered again, the new key alone passes
    pr::register(&b.pdir, &agent, &other_pub, None, None, pr::QUOTA_ENTRIES_PER_HOUR, pr::QUOTA_BYTES_PER_HOUR, pr::QUOTA_MAX_PAYLOAD, true).unwrap();
    let mut q = pr::Queue::new(&b.pdir);
    assert!(q.intake(&pr::sign(&other_seed, &agent, 10, "act", obj(&[("n", Value::Int(10))]), "system", None).unwrap(), T0).is_ok());
    assert_eq!(q.intake(&pr::sign(&b.seed, &agent, 11, "act", obj(&[("n", Value::Int(11))]), "system", None).unwrap(), T0).unwrap_err().reason, "bad_signature");
}

#[test]
fn types_streams_and_payload_bounds_are_enforced() {
    let b = Bench::new("bounds");
    pr::register(&b.pdir, "a2", &b.pub_hex, Some("note,act"), Some("work"), pr::QUOTA_ENTRIES_PER_HOUR, pr::QUOTA_BYTES_PER_HOUR, 40, false).unwrap();
    let mut q = pr::Queue::new(&b.pdir);
    let s = |seq: i64, t: &str, payload: Value, stream: &str| pr::sign(&b.seed, "a2", seq, t, payload, stream, None).unwrap();
    assert_eq!(q.intake(&s(1, "report", obj(&[("n", Value::Int(1))]), "work"), T0).unwrap_err().reason, "not_allowed");
    assert_eq!(q.intake(&s(2, "note", obj(&[("n", Value::Int(1))]), "system"), T0).unwrap_err().reason, "not_allowed");
    assert_eq!(q.intake(&s(2, "note", obj(&[("n", Value::Str("x".repeat(50)))]), "work"), T0).unwrap_err().reason, "payload_too_large");
    assert!(q.intake(&s(2, "note", obj(&[("n", Value::Int(1))]), "work"), T0).is_ok());
    // la borne même passe : quarante octets canoniques exactement · the very bound passes: exactly forty canonical bytes
    let at_bound = s(3, "note", obj(&[("n", Value::Str("x".repeat(32)))]), "work");
    assert!(pr::payload_bytes(&at_bound) == Ok(40));
    assert!(q.intake(&at_bound, T0).is_ok());
    assert_eq!(q.intake(&s(4, "note", obj(&[("n", Value::Str("x".repeat(33)))]), "work"), T0).unwrap_err().reason, "payload_too_large");
    assert_eq!(b.pending().len(), 2);
    assert_eq!(b.reasons(), ["not_allowed", "not_allowed", "payload_too_large", "ok", "ok", "payload_too_large"]);
}

// ------------------------------------------------------------------------------------------ A2 — le rejeu · the replay
#[test]
fn replay_by_sequence_or_nonce_is_refused_across_restarts() {
    let b = Bench::new("a2");
    let agent = b.agent("a2");
    b.register(&agent);
    let mut q = pr::Queue::new(&b.pdir);
    let p = b.signed(&agent, 1, obj(&[("once", Value::Bool(true))]));
    assert!(q.intake(&p, T0).is_ok());
    let e = q.intake(&p, T0).unwrap_err();                  // le même appel, capté et rejoué · the same call, captured and replayed
    assert_eq!(e.reason, "replay");
    assert!(e.sentence().contains("next number"));
    let same_seq = pr::sign(&b.seed, &agent, 1, "act", obj(&[("once", Value::Bool(true))]), "system", Some(HEX.to_string())).unwrap();
    assert_eq!(q.intake(&same_seq, T0).unwrap_err().reason, "replay");   // même numéro, autre aléa · same number, another nonce
    let same_nonce = pr::sign(&b.seed, &agent, 2, "act", obj(&[("once", Value::Bool(true))]), "system", Some(str_of(&p, "nonce"))).unwrap();
    let e = q.intake(&same_nonce, T0).unwrap_err();        // autre numéro, même aléa · another number, the same nonce
    assert_eq!(e.reason, "replay");
    assert!(e.sentence().contains("fresh nonce"));
    assert_eq!(b.pending().len(), 1);
    // un autre processus du serveur, un état perdu : la file même se souvient · another server process, a lost state: the queue itself remembers
    assert_eq!(pr::Queue::new(&b.pdir).intake(&p, T0).unwrap_err().reason, "replay");
    std::fs::remove_file(b.pdir.join(pr::STATE)).unwrap();
    assert_eq!(pr::Queue::new(&b.pdir).intake(&p, T0).unwrap_err().reason, "replay");
    let mut fresh = pr::Queue::new(&b.pdir);
    assert!(fresh.intake(&b.signed(&agent, 2, obj(&[("twice", Value::Bool(true))])), T0).is_ok());
    assert_eq!(b.reasons().iter().filter(|r| r.as_str() == "replay").count(), 5);
    assert!(b.pdir.join(pr::STATE).exists());
}

// ------------------------------------------------------------------------------------------ A3 — l'inondation · the flood
#[test]
fn quotas_and_the_queue_bound_refuse_and_trace() {
    let b = Bench::new("a3");
    let s = |agent: &str, seq: i64, n: i64| pr::sign(&b.seed, agent, seq, "note", obj(&[("n", Value::Int(n))]), "system", None).unwrap();
    pr::register(&b.pdir, "q", &b.pub_hex, None, None, 2, 60, pr::QUOTA_MAX_PAYLOAD, false).unwrap();
    assert!(pr::Queue::new(&b.pdir).intake(&s("q", 1, 1), T0).is_ok());
    assert!(pr::Queue::new(&b.pdir).intake(&s("q", 2, 2), T0).is_ok());
    let e = pr::Queue::new(&b.pdir).intake(&s("q", 3, 3), T0).unwrap_err();
    assert_eq!(e.reason, "quota");
    assert!(e.sentence().contains("2 entries in the hour"));
    assert!(pr::Queue::new(&b.pdir).intake(&s("q", 3, 3), T0 + pr::HOUR).is_ok());         // la fenêtre close à l'heure exacte · the window closes at the exact hour
    assert!(pr::Queue::new(&b.pdir).intake(&s("q", 4, 3), T0 + pr::HOUR).is_ok());         // la seconde de l'heure neuve · the second of the new hour
    assert_eq!(pr::Queue::new(&b.pdir).intake(&s("q", 5, 3), T0 + pr::HOUR).unwrap_err().reason, "quota");
    assert!(pr::Queue::new(&b.pdir).intake(&s("q", 5, 3), T0 + 2 * pr::HOUR).is_ok());     // la fenêtre close encore · the window closed again
    pr::register(&b.pdir, "b", &b.pub_hex, None, None, 100, 10, pr::QUOTA_MAX_PAYLOAD, false).unwrap();
    assert!(pr::Queue::new(&b.pdir).intake(&s("b", 1, 1), T0).is_ok());
    let e = pr::Queue::new(&b.pdir).intake(&s("b", 2, 2), T0).unwrap_err();
    assert_eq!(e.reason, "quota");
    assert!(e.sentence().contains("bytes in the hour"));
    assert!(pr::Queue::new(&b.pdir).intake(&s("b", 2, 2), T0 + pr::HOUR + 1).is_ok());
    // le quota d'octets à l'octet près : vingt octets canoniques exactement passent, vingt-et-un non · the bytes quota to the byte: exactly twenty canonical bytes pass, twenty-one do not
    pr::register(&b.pdir, "exact", &b.pub_hex, None, None, 100, 20, pr::QUOTA_MAX_PAYLOAD, false).unwrap();
    let seven = pr::sign(&b.seed, "exact", 1, "note", obj(&[("n", Value::Int(1))]), "system", None).unwrap();
    let thirteen = pr::sign(&b.seed, "exact", 2, "note", obj(&[("n", Value::Int(1)), ("m", Value::Int(2))]), "system", None).unwrap();
    assert_eq!((pr::payload_bytes(&seven), pr::payload_bytes(&thirteen)), (Ok(7), Ok(13)));
    assert!(pr::Queue::new(&b.pdir).intake(&seven, T0).is_ok());
    assert!(pr::Queue::new(&b.pdir).intake(&thirteen, T0).is_ok());
    let one_more = pr::sign(&b.seed, "exact", 3, "note", obj(&[("k", Value::Int(1))]), "system", None).unwrap();
    assert_eq!(pr::Queue::new(&b.pdir).intake(&one_more, T0).unwrap_err().reason, "quota");
    // la borne de la file, en nombre · the queue's bound, in count
    let agent = b.agent("a3");
    b.register(&agent);
    let over = b.signed(&agent, 1, obj(&[("after", Value::Str("bound".into()))]));
    let within = b.signed(&agent, 1, obj(&[("within", Value::Str("bound".into()))]));
    let n = b.pending().len();
    for i in 0..(pr::MAX_PENDING - n) {                   // exactement MAX_PENDING fichiers · exactly MAX_PENDING files
        std::fs::write(b.pdir.join(pr::PENDING).join(format!("pad-{:05}.json", i)), b"{}").unwrap();
    }
    assert_eq!(b.pending().len(), pr::MAX_PENDING);
    let e = pr::Queue::new(&b.pdir).intake(&over, T0).unwrap_err();
    assert_eq!(e.reason, "queue_full");
    assert!(e.sentence().contains("proposals list"));
    std::fs::remove_file(b.pdir.join(pr::PENDING).join("pad-00000.json")).unwrap();
    assert!(pr::Queue::new(&b.pdir).intake(&within, T0).is_ok());   // un de moins : la dernière place se prend · one fewer: the last place is taken
    assert_eq!(b.pending().len(), pr::MAX_PENDING);
    for i in 1..(pr::MAX_PENDING - n) {
        std::fs::remove_file(b.pdir.join(pr::PENDING).join(format!("pad-{:05}.json", i))).unwrap();
    }
    // la borne de la file, en octets · the queue's bound, in bytes
    let over = b.signed(&agent, 2, obj(&[("after", Value::Str("bound".into()))]));
    let within = b.signed(&agent, 3, obj(&[("within", Value::Str("bound".into()))]));
    let size_of = |p: &Value| pr::payload_bytes(p).unwrap() as u64;
    let others = || -> u64 { std::fs::read_dir(b.pdir.join(pr::PENDING)).unwrap().flatten().filter(|e| e.file_name() != "pad-big.json").map(|e| std::fs::metadata(e.path()).unwrap().len()).sum() };
    let big = b.pdir.join(pr::PENDING).join("pad-big.json");
    let fd = OpenOptions::new().write(true).create(true).truncate(true).open(&big).unwrap();
    fd.set_len(pr::MAX_PENDING_BYTES - others() - size_of(&over)).unwrap();   // la place exacte pour celle-ci · the exact room for this one
    drop(fd);
    assert!(pr::Queue::new(&b.pdir).intake(&over, T0).is_ok());
    let fd = OpenOptions::new().write(true).open(&big).unwrap();
    fd.set_len(pr::MAX_PENDING_BYTES - others() - size_of(&within) + 1).unwrap();   // un octet de trop · one byte too many
    drop(fd);
    let e = pr::Queue::new(&b.pdir).intake(&within, T0).unwrap_err();
    assert_eq!(e.reason, "queue_full");
    std::fs::remove_file(&big).unwrap();
    assert!(pr::Queue::new(&b.pdir).intake(&within, T0).is_ok());
    assert_eq!(b.pending().len(), n + 3);
    let set: BTreeSet<String> = b.calls().iter().filter_map(|c| c.get("reason").and_then(|r| r.as_str()).map(str::to_string)).collect();
    assert_eq!(set, ["quota".to_string(), "queue_full".to_string()].into_iter().collect());
}

#[test]
fn the_call_log_is_bounded_and_closes_the_queue_when_full() {
    let b = Bench::new("logfull");
    let agent = b.agent("l");
    b.register(&agent);
    let pad = format!("{{\"pad\":\"{}\"}}\n", "x".repeat(pr::REFUSALS_ROTATE_BYTES as usize));
    std::fs::write(b.pdir.join(pr::REFUSALS), &pad).unwrap();
    let mut q = pr::Queue::new(&b.pdir);
    assert!(q.intake(&b.signed(&agent, 1, obj(&[("a", Value::Int(1))])), T0).is_ok());
    assert!(b.pdir.join(pr::REFUSALS_OLD).exists());       // pleine : la génération tourne · full: the generation rotates
    assert!(std::fs::metadata(b.pdir.join(pr::REFUSALS)).unwrap().len() < pr::REFUSALS_ROTATE_BYTES);
    assert_eq!(b.calls().len(), 2);                         // les deux générations se lisent · both generations read
    std::fs::write(b.pdir.join(pr::REFUSALS), &pad).unwrap();
    let e = q.intake(&b.signed(&agent, 2, obj(&[("a", Value::Int(2))])), T0).unwrap_err();
    assert_eq!(e.reason, "log_full");                       // deux générations non recueillies : la file se ferme · two ungathered generations: the queue closes
    assert_eq!(b.pending().len(), 1);                       // nulle acceptation sans trace · no acceptance without a trace
    let mut j = b.journal();
    let r = pr::collect(&mut j, &b.pdir).unwrap();
    j.unlock();
    assert_eq!(r.get("calls").and_then(|v| v.as_int()), Some(2));
    assert_eq!(r.get("acts").and_then(|v| v.as_int()), Some(1));
    assert_eq!(std::fs::metadata(b.pdir.join(pr::REFUSALS)).unwrap().len(), 0);
    assert!(!b.pdir.join(pr::REFUSALS_OLD).exists());
    assert!(pr::Queue::new(&b.pdir).intake(&b.signed(&agent, 3, obj(&[("b", Value::Int(3))])), T0).is_ok());   // recueilli, la file rouverte · gathered, the queue reopens
    assert_eq!(b.pending().len(), 2);
    // le recueil nettoie l'état de ses fenêtres closes · the gathering clears the state of its closed windows
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
    let fresh = b.signed(&agent, 4, obj(&[("fresh", Value::Bool(true))]));
    assert!(pr::Queue::new(&b.pdir).intake(&fresh, now).is_ok());
    // la dernière entrée porte une fenêtre close depuis trois heures : seule la paie d'admission ne l'a pas encore filtrée · the last entry carries a window closed for three hours: the intake's own filter has not yet dropped it
    let old = b.signed(&agent, 5, obj(&[("old", Value::Bool(true))]));
    assert!(pr::Queue::new(&b.pdir).intake(&old, now - 3 * pr::HOUR).is_ok());
    let before_collect: Vec<i64> = b.state().get("agents").and_then(|a| a.get(&agent)).and_then(|a| a.get("window")).and_then(|w| match w { Value::Arr(x) => Some(x.iter().filter_map(|e| match e { Value::Arr(w) => w[0].as_int(), _ => None }).collect()), _ => None }).unwrap();
    assert!(before_collect.contains(&(now - 3 * pr::HOUR)), "{:?}", before_collect);
    let mut j = b.journal();
    pr::collect(&mut j, &b.pdir).unwrap();
    j.unlock();
    let st = b.state();
    let window = st.get("agents").and_then(|a| a.get(&agent)).and_then(|a| a.get("window")).and_then(|w| match w { Value::Arr(x) => Some(x.clone()), _ => None }).unwrap();
    let stamps: Vec<i64> = window.iter().filter_map(|e| match e { Value::Arr(w) => w[0].as_int(), _ => None }).collect();
    assert!(!stamps.contains(&(now - 3 * pr::HOUR)));        // la fenêtre close de trois heures est partie · the window closed for three hours is gone
    assert!(stamps.contains(&now));                          // la fenêtre vive demeure · the live window remains
    assert_eq!(st.get("agents").and_then(|a| a.get(&agent)).and_then(|a| a.get("last_seq")).and_then(|v| v.as_int()), Some(5));
}

// ------------------------------------------------------------------------------------------ A4 — l'enveloppe fausse · the wrong envelope
#[test]
fn the_holder_countersigns_rejects_and_collects_into_the_journal() {
    let b = Bench::new("a4");
    let agent = b.agent("a4");
    b.register(&agent);
    let mut j = b.journal();
    let before = j.entries().unwrap().len() as i64;
    let p = b.signed(&agent, 1, obj(&[("acte", Value::Str("compte rendu".into())), ("n", Value::Int(3))]));
    let pid = pr::proposal_id(&p).unwrap();
    let mut q = pr::Queue::new(&b.pdir);
    assert!(q.intake(&p, T0).is_ok());
    let listed = pr::list_pending(&b.pdir).unwrap();
    let mine = listed.iter().find(|x| str_of(x, "id") == pid).unwrap();
    assert_eq!(mine.get("valid"), Some(&Value::Bool(true)));
    assert_eq!(mine.get("payload_bytes").and_then(|v| v.as_int()), Some(pr::payload_bytes(&p).unwrap() as i64));
    assert!(mine.get("payload").is_none());                 // la charge ne se relit pas en liste · the payload is not re-read in the list
    assert_eq!(canonical_of(mine).matches("\"id\"").count(), 1, "{}", canonical_of(mine));   // une seule clé `id` · one `id` key alone
    let r = pr::accept(&mut j, &b.pdir, &pid).unwrap();
    assert_eq!(str_of(&r, "status"), "accepted");
    assert_eq!(r.get("entry_seq").and_then(|v| v.as_int()), Some(before + 1));
    assert_eq!(r.get("act_seq").and_then(|v| v.as_int()), Some(before + 2));
    let entries = j.entries().unwrap();
    let by_seq = |s: i64| entries.iter().find(|e| e.get("seq").and_then(|v| v.as_int()) == Some(s)).unwrap().clone();
    let e1 = by_seq(before + 1);
    assert_eq!(e1.get("payload"), p.get("payload"));         // l'entrée proposée, à l'identique · the proposed entry, identical
    assert_eq!((str_of(&e1, "type"), str_of(&e1, "stream")), ("act".to_string(), "system".to_string()));
    let act = by_seq(before + 2);
    assert_eq!((str_of(&act, "type"), str_of(&act, "stream")), (pr::ACT_COUNTERSIGNED.to_string(), pr::STREAM.to_string()));
    let ap = act.get("payload").unwrap();
    assert_eq!(str_of(ap, "id"), pid);
    assert_eq!(str_of(ap, "agent"), agent);
    assert_eq!(ap.get("pseq").and_then(|v| v.as_int()), Some(1));
    assert_eq!(ap.get("sig"), p.get("sig"));
    assert_eq!(ap.get("entry_seq").and_then(|v| v.as_int()), Some(before + 1));
    assert!(!b.pdir.join(pr::PENDING).join(format!("{}.json", pid)).exists());
    assert!(b.pdir.join(pr::DONE).join(format!("{}.json", pid)).exists());
    // le jugement est idempotent par le journal · the judgement is idempotent through the journal
    let again = pr::accept(&mut j, &b.pdir, &pid).unwrap();
    assert_eq!((str_of(&again, "status"), str_of(&again, "act"), again.get("act_seq").and_then(|v| v.as_int())), ("already_judged".to_string(), pr::ACT_COUNTERSIGNED.to_string(), Some(before + 2)));
    assert_eq!(str_of(&pr::reject(&mut j, &b.pdir, &pid, "trop tard").unwrap(), "status"), "already_judged");
    assert_eq!(j.verify().unwrap().head_seq, before + 2);
    // un refus motivé entre au journal · a motivated refusal enters the journal
    let p2 = b.signed(&agent, 2, obj(&[("brouillon", Value::Bool(true))]));
    let pid2 = pr::proposal_id(&p2).unwrap();
    assert!(q.intake(&p2, T0).is_ok());
    let r = pr::reject(&mut j, &b.pdir, &pid2, "hors périmètre").unwrap();
    let act2 = j.entries().unwrap().into_iter().filter(|e| str_of(e, "type") == pr::ACT_REJECTED).last().unwrap();
    assert_eq!(r.get("act_seq").and_then(|v| v.as_int()), act2.get("seq").and_then(|v| v.as_int()));
    assert_eq!(str_of(act2.get("payload").unwrap(), "reason"), "hors périmètre");
    assert!(b.pdir.join(pr::DONE).join(format!("{}.json", pid2)).exists());
    assert_eq!(pr::reject(&mut j, &b.pdir, &pid2, "").unwrap_err().reason, "bad_reason");
    assert_eq!(pr::reject(&mut j, &b.pdir, &pid2, &"é".repeat(513)).unwrap_err().reason, "bad_reason");
    // un identifiant inconnu, un nom qui n'en est pas un · an unknown identifier, a name that is not one
    assert_eq!(pr::accept(&mut j, &b.pdir, &"0".repeat(16)).unwrap_err().reason, "no_such_proposal");
    assert_eq!(pr::accept(&mut j, &b.pdir, "../agents").unwrap_err().reason, "no_such_proposal");
    assert_eq!(pr::accept(&mut j, &b.pdir, "zz").unwrap_err().reason, "no_such_proposal");
    // un fichier de la file altéré ne se contresigne pas : il se refuse et reste · an altered file of the queue is not countersigned: it is refused and stays
    let p3 = b.signed(&agent, 3, obj(&[("x", Value::Int(1))]));
    let pid3 = pr::proposal_id(&p3).unwrap();
    assert!(q.intake(&p3, T0).is_ok());
    std::fs::write(b.pdir.join(pr::PENDING).join(format!("{}.json", pid3)), pr::canonical(&with(&p3, "payload", obj(&[("x", Value::Int(2))])))).unwrap();
    let e = pr::accept(&mut j, &b.pdir, &pid3).unwrap_err();
    assert!(e.sentence().contains("does not hold the proposal its name announces"), "{}", e.sentence());
    assert!(b.pdir.join(pr::PENDING).join(format!("{}.json", pid3)).exists());
    // la borne même passe : cinq cent douze caractères · the very bound passes: five hundred and twelve characters
    let p_bound = b.signed(&agent, 30, obj(&[("at", Value::Str("bound".into()))]));
    let pid_bound = pr::proposal_id(&p_bound).unwrap();
    assert!(q.intake(&p_bound, T0).is_ok());
    let r = pr::reject(&mut j, &b.pdir, &pid_bound, &"é".repeat(512)).unwrap();
    assert_eq!(str_of(&r, "status"), "rejected");
    // le recueil entre au journal signé, par actes bornés · the gathering enters the signed journal, in bounded acts
    let n_calls = b.calls().len();
    assert!(n_calls > 2);
    let head_before_collect = j.verify().unwrap().head_seq;
    let r = pr::collect(&mut j, &b.pdir).unwrap();
    assert_eq!(r.get("calls").and_then(|v| v.as_int()), Some(n_calls as i64));
    let acts: Vec<Value> = j.entries().unwrap().into_iter().filter(|e| str_of(e, "type") == pr::ACT_CALLS && e.get("seq").and_then(|v| v.as_int()) > Some(head_before_collect)).collect();
    assert_eq!(acts.len(), 1);
    assert_eq!(acts[0].get("payload").and_then(|x| x.get("count")).and_then(|v| v.as_int()), Some(n_calls as i64));
    assert_eq!(acts[0].get("payload").and_then(|x| x.get("calls")).and_then(arr_len), Some(n_calls));
    assert_eq!(str_of(&acts[0], "stream"), pr::STREAM);
    assert!(b.calls().is_empty());
    assert!(j.verify().unwrap().ok);
    j.unlock();
}

// ------------------------------------------------------------------------------------------ l'état coupé · the cut state
#[test]
fn a_torn_state_is_told_and_reborn_by_the_collect_gesture() {
    let b = Bench::new("torn-state");
    let agent = b.agent("t");
    b.register(&agent);
    let p = b.signed(&agent, 1, obj(&[("s", Value::Int(1))]));
    assert!(pr::Queue::new(&b.pdir).intake(&p, T0).is_ok());
    std::fs::write(b.pdir.join(pr::STATE), b"{\"v\": 1, \"agents\": {\"").unwrap();   // une sauvegarde coupée · a cut save
    let mut fresh = pr::Queue::new(&b.pdir);
    let e = fresh.intake(&b.signed(&agent, 2, obj(&[("s", Value::Int(2))])), T0).unwrap_err();
    assert_eq!(e.reason, "state_unreadable");
    assert!(e.sentence().contains("collect"));
    assert_eq!(b.pending().len(), 1);
    std::fs::write(b.pdir.join(pr::STATE), b"{\"v\": 2, \"agents\": {}}").unwrap();   // une version inconnue · an unknown version
    assert_eq!(pr::Queue::new(&b.pdir).intake(&b.signed(&agent, 2, obj(&[("s", Value::Int(2))])), T0).unwrap_err().reason, "state_unreadable");
    std::fs::write(b.pdir.join(pr::STATE), b"{\"v\": 1, \"agents\": {\"").unwrap();
    let mut j = b.journal();
    pr::collect(&mut j, &b.pdir).unwrap();
    j.unlock();
    let mut fresh = pr::Queue::new(&b.pdir);
    assert_eq!(fresh.intake(&p, T0).unwrap_err().reason, "replay");   // renaît de la file : le rejeu se voit toujours · reborn from the queue: the replay is still seen
    assert!(fresh.intake(&b.signed(&agent, 2, obj(&[("s", Value::Int(2))])), T0).is_ok());
    // un état disparu renaît sans dommage · a vanished state is reborn unhurt
    std::fs::remove_file(b.pdir.join(pr::STATE)).unwrap();
    assert_eq!(pr::Queue::new(&b.pdir).intake(&p, T0).unwrap_err().reason, "replay");
    // l'état renaît à l'écriture suivante, au mode 0600 · the state is reborn at the next write, at mode 0600
    assert!(pr::Queue::new(&b.pdir).intake(&b.signed(&agent, 3, obj(&[])), T0).is_ok());
    assert_eq!(std::fs::metadata(b.pdir.join(pr::STATE)).unwrap().permissions().mode() & 0o777, 0o600);
    std::fs::set_permissions(b.pdir.join(pr::STATE), std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(pr::Queue::new(&b.pdir).intake(&b.signed(&agent, 4, obj(&[])), T0).is_ok());
    assert_eq!(std::fs::metadata(b.pdir.join(pr::STATE)).unwrap().permissions().mode() & 0o777, 0o600);   // réécrit, il reprend son mode · rewritten, it takes its mode again
}

// ------------------------------------------------------------------------------------------ l'agent signe, le porteur inscrit · the agent signs, the holder registers
#[test]
fn the_registry_gestures_and_the_agent_helper_signs() {
    let b = Bench::new("helper");
    let d = b.root.join("agent");
    let key = d.join("k.seed");
    let pub_hex = pr::keygen(&key).unwrap();
    assert_eq!(pub_hex.len(), 64);
    assert_eq!(std::fs::metadata(&key).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(std::fs::metadata(&d).unwrap().permissions().mode() & 0o777, 0o700);
    assert_eq!(pr::keygen(&key).unwrap_err().reason, "key_exists");   // jamais écrasée · never overwritten
    let seed = pr::read_key(&key).unwrap();
    assert_eq!(hex::encode(ed25519_publickey(&seed)), pub_hex);
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(pr::read_key(&key).unwrap_err().reason, "bad_key_mode");
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o400)).unwrap();
    assert_eq!(pr::read_key(&key).unwrap(), seed);
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::write(&key, [0u8; 31]).unwrap();
    assert_eq!(pr::read_key(&key).unwrap_err().reason, "bad_key");
    assert_eq!(pr::read_key(&d.join("nowhere")).unwrap_err().reason, "io_error");
    // signe · signs
    let p = pr::sign(&seed, "a", 1, "act", obj(&[("n", Value::Int(1))]), "system", None).unwrap();
    assert_eq!(str_of(&p, "schema"), pr::SCHEMA);
    assert_eq!(str_of(&p, "sig").len(), 128);
    assert!(pr::validate_shape(&p).is_ok());
    let pid = pr::proposal_id(&p).unwrap();
    assert_eq!(pid.len(), 16);
    assert!(pr::check_signature(&p, &pub_hex).unwrap());
    assert!(!pr::check_signature(&with(&p, "payload", obj(&[("n", Value::Int(2))])), &pub_hex).unwrap());
    assert!(!pr::check_signature(&p, &"00".repeat(32)).unwrap());
    assert!(!pr::check_signature(&with(&p, "sig", Value::Str("00".repeat(64))), &pub_hex).unwrap());
    assert_eq!(pr::check_signature(&p, "zz").unwrap_err().reason, "bad_schema");
    let forced = pr::sign(&seed, "a", 1, "act", obj(&[]), "system", Some(HEX.to_string())).unwrap();
    assert_eq!(str_of(&forced, "nonce"), HEX);
    let again = pr::sign(&seed, "a", 1, "act", obj(&[]), "system", None).unwrap();
    assert_ne!(str_of(&again, "nonce"), str_of(&forced, "nonce"));   // l'aléa change à chaque signature · the nonce changes at every signature
    // le compteur · the counter
    let counter = d.join("seq");
    assert_eq!(pr::next_seq(&counter).unwrap(), 1);
    assert_eq!(pr::next_seq(&counter).unwrap(), 2);
    std::fs::write(&counter, "abc\n").unwrap();
    assert_eq!(pr::next_seq(&counter).unwrap_err().reason, "bad_counter");
    std::fs::write(&counter, format!("{}\n", pr::MAX_SEQ)).unwrap();
    assert_eq!(pr::next_seq(&counter).unwrap_err().reason, "bad_counter");
    std::fs::write(&counter, "-1\n").unwrap();
    assert_eq!(pr::next_seq(&counter).unwrap_err().reason, "bad_counter");
}

#[test]
fn register_refuses_a_bad_agent_key_quota_or_name_and_never_silently_replaces() {
    let b = Bench::new("register");
    let q = |a: &str, k: &str, t: Option<&str>, s: Option<&str>, e: i64, by: i64, m: i64, r: bool| pr::register(&b.pdir, a, k, t, s, e, by, m, r).map(|_| ()).map_err(|e| e.reason);
    let (e, by, m) = (pr::QUOTA_ENTRIES_PER_HOUR, pr::QUOTA_BYTES_PER_HOUR, pr::QUOTA_MAX_PAYLOAD);
    assert_eq!(q("bad agent!", &b.pub_hex, None, None, e, by, m, false).unwrap_err(), "bad_agent");
    assert_eq!(q("", &b.pub_hex, None, None, e, by, m, false).unwrap_err(), "bad_agent");
    assert_eq!(q(".leading", &b.pub_hex, None, None, e, by, m, false).unwrap_err(), "bad_agent");
    assert_eq!(q("ok", "ZZ", None, None, e, by, m, false).unwrap_err(), "bad_pubkey");
    assert_eq!(q("ok", &"a".repeat(63), None, None, e, by, m, false).unwrap_err(), "bad_pubkey");
    assert_eq!(q("ok", &b.pub_hex, None, None, 0, by, m, false).unwrap_err(), "bad_quota");
    assert_eq!(q("ok", &b.pub_hex, None, None, 100_001, by, m, false).unwrap_err(), "bad_quota");
    assert_eq!(q("ok", &b.pub_hex, None, None, e, 0, m, false).unwrap_err(), "bad_quota");
    assert_eq!(q("ok", &b.pub_hex, None, None, e, by, 0, false).unwrap_err(), "bad_quota");
    assert_eq!(q("ok", &b.pub_hex, None, None, e, by, pr::MAX_PAYLOAD_BYTES + 1, false).unwrap_err(), "bad_quota");
    assert_eq!(q("ok", &b.pub_hex, Some("bad name"), None, e, by, m, false).unwrap_err(), "bad_schema");
    assert_eq!(q("ok", &b.pub_hex, None, Some("bad name"), e, by, m, false).unwrap_err(), "bad_schema");
    assert!(!b.pdir.join(pr::REGISTRY).exists());          // rien ne s'écrit d'un refus · nothing is written on a refusal
    // la clé se pose en minuscules, les noms triés et dédupliqués · the key is laid lowercased, the names sorted and deduplicated
    let entry = pr::register(&b.pdir, "ok", &b.pub_hex, Some("b, a,b ,,"), None, e, by, m, false).unwrap();
    assert_eq!(str_of(&entry, "pubkey"), b.pub_hex);
    assert_eq!(entry.get("types"), Some(&Value::Arr(vec![Value::Str("a".into()), Value::Str("b".into())])));
    assert_eq!(entry.get("streams"), Some(&Value::Null));
    assert_eq!(entry.get("revoked"), Some(&Value::Null));
    // la borne des octets par heure est la sienne (1 Gio), non celle d'une charge ; celle des entrées, cent mille · the hourly bytes bound is its own (1 GiB), not a payload's; the entries', one hundred thousand
    assert_eq!(q("octets", &b.pub_hex, None, None, e, (pr::MAX_PAYLOAD_BYTES as i64) * 2, pr::QUOTA_MAX_PAYLOAD, false).map(|_| "ok".to_string()), Ok("ok".to_string()));
    assert_eq!(q("entrees", &b.pub_hex, None, None, 100_000, by, pr::QUOTA_MAX_PAYLOAD, false).map(|_| "ok".to_string()), Ok("ok".to_string()));
    assert_eq!(q("entrees", &b.pub_hex, None, None, 100_001, by, pr::QUOTA_MAX_PAYLOAD, false).unwrap_err(), "bad_quota");
    assert_eq!(std::fs::metadata(b.pdir.join(pr::REGISTRY)).unwrap().permissions().mode() & 0o777, 0o600);
    assert!(!b.pdir.join(format!("{}.tmp", pr::REGISTRY)).exists());
    // un agent existant ne se remplace pas en silence · an existing agent is not silently replaced
    assert_eq!(q("ok", &b.pub_hex, None, None, e, by, m, false).unwrap_err(), "agent_exists");
    let replaced = pr::register(&b.pdir, "ok", &b.pub_hex, None, None, e, by, m, true).unwrap();
    assert_eq!(replaced.get("types"), Some(&Value::Null));
    let empty = pr::register(&b.pdir, "empty", &b.pub_hex, Some(""), Some("  "), e, by, m, false).unwrap();   // une liste vide n'est aucune restriction · an empty list is no restriction
    assert_eq!((empty.get("types"), empty.get("streams")), (Some(&Value::Null), Some(&Value::Null)));
    assert_eq!(pr::load_registry(&b.pdir).unwrap().get("agents").and_then(|a| a.as_obj()).map(|o| o.len()), Some(4));   // ok, octets, entrees, empty
    // révoque · revokes
    assert_eq!(pr::revoke(&b.pdir, "ghost", "").unwrap_err().reason, "unknown_agent");
    let revoked = pr::revoke(&b.pdir, "ok", "why").unwrap();
    assert_eq!(str_of(revoked.get("revoked").unwrap(), "reason"), "why");
    assert!(pr::load_registry(&b.pdir).unwrap().get("agents").and_then(|a| a.get("ok")).and_then(|x| x.get("revoked")).unwrap().as_obj().is_some());
    // un registre altéré se refuse, ne se répare pas · an altered registry is refused, not repaired
    let path = b.pdir.join(pr::REGISTRY);
    for bad in ["{", "{\"v\": 2, \"agents\": {}}", "{\"v\": 1}", "{\"v\": 1, \"agents\": []}", "{\"v\": 1, \"agents\": {\"ok\": {\"pubkey\": \"zz\"}}}", "{\"v\": 1, \"agents\": {\"bad agent!\": {\"pubkey\": \"".to_string().as_str()] {
        std::fs::write(&path, bad).unwrap();
        assert_eq!(pr::load_registry(&b.pdir).unwrap_err().reason, "registry_invalid", "{}", bad);
    }
    std::fs::write(&path, [0xff, 0xfe]).unwrap();
    assert_eq!(pr::load_registry(&b.pdir).unwrap_err().reason, "registry_invalid");
    std::fs::remove_file(&path).unwrap();
    assert_eq!(pr::load_registry(&b.pdir).unwrap_err().reason, "registry_unreadable");
    assert_eq!(pr::list_pending(&b.pdir).unwrap_err().reason, "registry_unreadable");
}

// ------------------------------------------------------------------------------------------ la liste et la relecture · the list and the re-reading
#[test]
fn list_pending_marks_unreadable_files_and_files_that_do_not_match_their_name() {
    let b = Bench::new("list");
    let agent = b.agent("l");
    b.register(&agent);
    let p = b.signed(&agent, 1, obj(&[("n", Value::Int(1))]));
    let pid = pr::proposal_id(&p).unwrap();
    assert!(pr::Queue::new(&b.pdir).intake(&p, T0).is_ok());
    std::fs::write(b.pdir.join(pr::PENDING).join("not-an-id.json"), b"{").unwrap();
    let listed = pr::list_pending(&b.pdir).unwrap();
    assert_eq!(listed.len(), 2);
    let unreadable = listed.iter().find(|x| str_of(x, "file") == "not-an-id.json").unwrap();
    assert_eq!(unreadable.get("valid"), Some(&Value::Bool(false)));
    assert!(str_of(unreadable, "why").starts_with("unreadable: "), "{}", str_of(unreadable, "why"));
    assert!(unreadable.get("id").is_none(), "{:?}", canonical_of(unreadable));   // sans identifiant, comme la référence · no identifier, as the reference
    assert_eq!(canonical_of(unreadable).matches("\"id\"").count(), 0);
    // un fichier qui ne tient pas la proposition que son nom annonce · a file that does not hold the proposal its name announces
    let other = b.signed(&agent, 2, obj(&[("n", Value::Int(2))]));
    std::fs::write(b.pdir.join(pr::PENDING).join(format!("{}.json", pid)), pr::canonical(&other)).unwrap();
    let e = pr::read_proposal(&b.pdir, &pid).unwrap_err();
    assert_eq!(e.reason, "bad_schema");
    assert!(e.sentence().contains("does not hold the proposal its name announces"));
    std::fs::write(b.pdir.join(pr::PENDING).join(format!("{}.json", pid)), b"\xff\xfe").unwrap();
    assert_eq!(pr::read_proposal(&b.pdir, &pid).unwrap_err().reason, "bad_schema");
    assert_eq!(pr::read_proposal(&b.pdir, "zz").unwrap_err().reason, "no_such_proposal");
    let mut j = b.journal();
    assert_eq!(pr::accept(&mut j, &b.pdir, &pid).unwrap_err().reason, "bad_schema");
    j.unlock();
}

#[test]
fn review_names_the_fault_of_a_proposal_at_the_current_registry() {
    let b = Bench::new("review");
    let agent = b.agent("r");
    b.register(&agent);
    let reg = pr::load_registry(&b.pdir).unwrap();
    let p = b.signed(&agent, 1, obj(&[("n", Value::Int(1))]));
    let v = pr::review(&p, &reg);
    assert_eq!(v.get("valid"), Some(&Value::Bool(true)));
    assert_eq!(str_of(&v, "id"), pr::proposal_id(&p).unwrap());
    assert_eq!(v.get("payload_bytes").and_then(|x| x.as_int()), Some(pr::payload_bytes(&p).unwrap() as i64));
    assert_eq!(v.get("payload"), p.get("payload"));
    let ghost = pr::sign(&b.seed, "ghost", 1, "act", obj(&[]), "system", None).unwrap();
    let v = pr::review(&ghost, &reg);
    assert_eq!(v.get("valid"), Some(&Value::Bool(false)));
    assert!(str_of(&v, "why").starts_with("unknown_agent"));
    assert_eq!(str_of(&v, "id"), pr::proposal_id(&ghost).unwrap());
    pr::revoke(&b.pdir, &agent, "x").unwrap();
    let reg2 = pr::load_registry(&b.pdir).unwrap();
    let v = pr::review(&p, &reg2);
    assert!(str_of(&v, "why").starts_with("revoked"));
    let forged = with(&p, "payload", obj(&[("n", Value::Int(2))]));
    assert!(str_of(&pr::review(&forged, &reg), "why").starts_with("bad_signature"));
    let bad = with(&p, "seq", Value::Int(0));
    let v = pr::review(&bad, &reg);
    assert!(str_of(&v, "why").starts_with("bad_schema"));
    assert!(v.get("id").is_none(), "{:?}", canonical_of(&v));   // sans identifiant quand la forme ne se tient pas, comme la référence · no identifier when the shape does not hold, as the reference
    assert!(str_of(&pr::review(&Value::Null, &reg), "why").starts_with("bad_schema"));
}

// ------------------------------------------------------------------------------------------ le serveur sert la voie · the server serves the route
#[test]
fn the_server_serves_the_open_route_and_traces_every_call() {
    let b = Bench::new("server");
    let agent = b.agent("s");
    b.register(&agent);
    let mut srv = Server::new(&b.home, "en", Some(&b.pdir)).unwrap();
    let p = b.signed(&agent, 1, obj(&[("via", Value::Str("server".into()))]));
    let (c, err) = call(&mut srv, "entry_propose", obj(&[("proposal", p.clone())]));
    assert!(!err, "{:?}", c);
    assert_eq!(c.get("ok"), Some(&Value::Bool(true)));
    assert_eq!(str_of(&c, "id"), pr::proposal_id(&p).unwrap());
    let (c, err) = call(&mut srv, "entry_propose", obj(&[("proposal", p.clone())]));
    assert!(err);
    assert_eq!(str_of(&c, "reason"), "replay");
    assert_eq!(c.get("journal_written"), Some(&Value::Bool(false)));
    assert_eq!(str_of(&c, "tool"), "entry_propose");
    assert_eq!(str_of(&c, "agent"), agent);
    assert_eq!(c.get("seq").and_then(|v| v.as_int()), Some(1));
    assert_eq!(str_of(&c, "nonce"), str_of(&p, "nonce"));
    assert!(str_of(&c, "error").starts_with("replay: "));
    let calls = b.calls();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls.iter().map(|c| c.get("accepted")).collect::<Vec<_>>(), [Some(&Value::Bool(true)), Some(&Value::Bool(false))]);
    assert_eq!(triade_rs::journal::head(&b.home).unwrap().0, 1);   // rien au journal signé · nothing in the signed journal
    // l'ère héritée sert l'outil pareil · the legacy era serves the tool alike
    let init = answered(srv.handle(&obj(&[("jsonrpc", Value::Str("2.0".into())), ("id", Value::Int(0)), ("method", Value::Str("initialize".into())), ("params", obj(&[("protocolVersion", Value::Str("2025-06-18".into()))]))])));
    assert_eq!(str_of(init.get("result").unwrap(), "protocolVersion"), "2025-06-18");
    let legacy = answered(srv.handle(&obj(&[("jsonrpc", Value::Str("2.0".into())), ("id", Value::Int(4)), ("method", Value::Str("tools/call".into())), ("params", obj(&[("name", Value::Str("entry_propose".into())), ("arguments", obj(&[("proposal", b.signed(&agent, 2, obj(&[("legacy", Value::Bool(true))])))]))]))])));
    assert!(legacy.get("result").and_then(|r| r.get("structuredContent")).and_then(|c| c.get("ok")) == Some(&Value::Bool(true)));
    assert!(legacy.get("result").and_then(|r| r.get("resultType")).is_none());
    let listed = tools_of(&mut srv);
    assert_eq!(listed.len(), 9);                            // la liste ne dépend pas de l'ère · the list does not depend on the era
}

/// Un refus, ou le nom du cas qui passa · a refusal, or the name of the case that passed.
trait UnwrapErrOrPass {
    fn unwrap_err_or_else(self, name: &str) -> pr::Refusal;
}
impl UnwrapErrOrPass for Result<Value, pr::Refusal> {
    fn unwrap_err_or_else(self, name: &str) -> pr::Refusal {
        match self { Ok(_) => panic!("la proposition entra alors qu'un refus était attendu · the proposal entered while a refusal was expected: {}", name), Err(e) => e }
    }
}

// ------------------------------------------------------------------------------------------ les survivants de la passe, fermés par l'épreuve · the pass's survivors, closed by the trial
#[test]
fn a_refusal_displays_its_sentence_and_names_its_reason() {
    let e = pr::Refusal { reason: "replay".into(), detail: "nonce already seen".into() };
    assert_eq!(format!("{}", e), "replay: nonce already seen");
    assert_eq!(e.to_string(), e.sentence());
    let bare = pr::Refusal { reason: "log_full".into(), detail: String::new() };
    assert_eq!(bare.to_string(), "log_full");                // sans détail, la raison seule · with no detail, the reason alone
}

#[test]
fn the_server_stamps_the_quota_window_with_its_own_clock() {
    let b = Bench::new("clock");
    let agent = b.agent("c");
    b.register(&agent);
    let mut srv = Server::new(&b.home, "en", Some(&b.pdir)).unwrap();
    let before = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
    let (c, err) = call(&mut srv, "entry_propose", obj(&[("proposal", b.signed(&agent, 1, obj(&[])))]));
    assert!(!err, "{:?}", c);
    let after = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
    let st = b.state();
    let window = st.get("agents").and_then(|a| a.get(&agent)).and_then(|a| a.get("window")).and_then(|w| match w { Value::Arr(a) => Some(a.clone()), _ => None }).expect("fenêtre · window");
    assert_eq!(window.len(), 1);
    let stamped = window[0].as_arr_first_int();
    assert!(before <= stamped && stamped <= after, "{} hors de [{}, {}]", stamped, before, after);   // l'horloge du serveur, ni zéro ni un · the server's clock, neither zero nor one
}

trait ArrFirstInt {
    fn as_arr_first_int(&self) -> i64;
}
impl ArrFirstInt for Value {
    fn as_arr_first_int(&self) -> i64 {
        match self { Value::Arr(a) => a[0].as_int().expect("un entier · an integer"), _ => panic!("un tableau · an array") }
    }
}

#[test]
fn a_state_with_malformed_windows_is_read_without_panicking() {
    let b = Bench::new("bad-window");
    let agent = b.agent("w");
    b.register(&agent);
    assert!(pr::Queue::new(&b.pdir).intake(&b.signed(&agent, 1, obj(&[])), T0).is_ok());
    // un état aux champs mal formés : des fenêtres d'un, de trois éléments ou sans entier, des aléas qui n'en sont pas, un numéro qui n'en est pas un ·
    // a state with malformed fields: windows of one, of three elements or without an integer, nonces that are not, a number that is not one
    let window = Value::Arr(vec![Value::Arr(vec![Value::Int(1)]), Value::Arr(vec![Value::Int(2), Value::Int(3), Value::Int(4)]), Value::Arr(vec![Value::Str("a".into()), Value::Int(1)]), Value::Arr(vec![Value::Int(5)]), Value::Int(7)]);
    let nonces = Value::Arr(vec![Value::Int(1), Value::Str("keep".into()), Value::Null]);
    let entry = obj(&[("last_seq", Value::Str("not-a-number".into())), ("nonces", nonces), ("window", window)]);
    let agents = Value::Obj(vec![(agent.clone(), entry)]);
    let malformed = obj(&[("v", Value::Int(1)), ("agents", agents)]);
    std::fs::write(b.pdir.join(pr::STATE), triade_rs::json::canonical_json(&malformed)).unwrap();
    let mut q = pr::Queue::new(&b.pdir);
    let c = q.intake(&b.signed(&agent, 2, obj(&[])), T0).unwrap();   // rien ne panique : le mal formé s'ignore, le repli compte la file · nothing panics: the malformed is ignored, the fallback counts the queue
    assert_eq!(c.get("ok"), Some(&Value::Bool(true)));
    let e = q.intake(&b.signed(&agent, 2, obj(&[])), T0 + 1).unwrap_err();
    assert_eq!(e.reason, "replay");                           // le numéro déjà atteint, lu à la file même · the reached number, read from the queue itself
    let st = b.state();
    let a = st.get("agents").and_then(|x| x.get(&agent)).unwrap();
    assert_eq!(a.get("last_seq").and_then(|v| v.as_int()), Some(2));   // réécrit propre · cleanly rewritten
    assert!(a.get("nonces").and_then(|v| match v { Value::Arr(x) => Some(x.iter().all(|n| matches!(n, Value::Str(_))) && x.len() == 3), _ => None }).unwrap());   // l'aléa tenu, ceux de la file, le neuf · the kept nonce, the queue's, the new one
}

#[test]
fn the_command_line_registers_revokes_lists_and_collects_into_the_journal() {
    let b = Bench::new("cli");
    let agent = b.agent("cli");
    let args = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<String>>();
    let home = b.home.to_str().unwrap();
    let pdir = b.pdir.to_str().unwrap();
    let j0 = b.journal();
    let before = j0.entries().unwrap().len() as i64;
    drop(j0);
    let ok = pr::run_command("proposals", &args(&["register", "--home", home, "--dir", pdir, "--agent", &agent, "--pubkey", &b.pub_hex, "--types", "act", "--per-hour", "7"]));
    assert_eq!(ok.unwrap(), std::process::ExitCode::SUCCESS);   // la sortie est propre, non une sortie en échec · a clean exit, not a failing one
    let reg = pr::load_registry(&b.pdir).unwrap();
    let e = reg.get("agents").and_then(|a| a.get(&agent)).unwrap();
    assert_eq!((e.get("entries_per_hour").and_then(|v| v.as_int()), e.get("types")), (Some(7), Some(&Value::Arr(vec![Value::Str("act".into())]))));
    let mut j1 = b.journal();
    let entries = j1.entries().unwrap();
    let act = entries.iter().find(|x| str_of(x, "type") == pr::ACT_REGISTERED).expect("l'acte d'inscription · the registering act");
    assert_eq!(act.get("payload").and_then(|p| p.get("agent")).and_then(|v| v.as_str()), Some(agent.as_str()));
    assert_eq!(act.get("payload").and_then(|p| p.get("pubkey")).and_then(|v| v.as_str()), Some(b.pub_hex.as_str()));   // l'acte porte l'entrée inscrite · the act carries the registered entry
    assert_eq!(act.get("payload").and_then(|p| p.get("entries_per_hour")).and_then(|v| v.as_int()), Some(7));
    assert_eq!(str_of(act, "stream"), pr::STREAM);
    drop(entries);
    j1.unlock();
    // un agent existant, sans --replace : la ligne de commande nomme le refus · an existing agent, without --replace: the command line names the refusal
    let again = pr::run_command("proposals", &args(&["register", "--home", home, "--dir", pdir, "--agent", &agent, "--pubkey", &b.pub_hex]));
    assert!(again.is_err() && again.unwrap_err().contains("agent_exists"));
    assert!(pr::run_command("proposals", &args(&["register", "--home", home, "--dir", pdir, "--agent", &agent, "--pubkey", &b.pub_hex, "--per-hour", "x"])).is_err());
    assert!(pr::run_command("proposals", &args(&["register", "--home", home, "--agent", &agent, "--pubkey", &b.pub_hex])).is_ok());   // --dir absent : le dossier par défaut du domicile · no --dir: the home's default folder
    assert!(b.home.join("proposals").join(pr::REGISTRY).exists());
    // une proposition entre, se liste, se contresigne, se recueille par la ligne de commande · a proposal enters, is listed, countersigned, gathered by the command line
    let mut q = pr::Queue::new(&b.pdir);
    let p = b.signed(&agent, 1, obj(&[("via", Value::Str("cli".into()))]));
    let c = q.intake(&p, T0).unwrap();
    let pid = str_of(&c, "id");
    assert!(pr::run_command("proposals", &args(&["list", "--home", home, "--dir", pdir])).is_ok());
    // les mots de la ligne de commande se lisent sur sa sortie, au fil du binaire · the command line's words are read on its output, through the binary
    let spoken = |a: &[&str]| {
        let o = std::process::Command::new(env!("CARGO_BIN_EXE_triade-rs")).args(a).output().unwrap();
        (o.status.success(), String::from_utf8_lossy(&o.stderr).into_owned())   // les mots humains vont au flux d'erreur, le JSON canonique à la sortie · human words go to the error stream, canonical JSON to the output
    };
    let (ok, text) = spoken(&["proposals", "list", "--home", home, "--dir", pdir]);
    assert!(ok && text.contains(&format!("{}  {}  séq·seq 1  act  ", pid, agent)) && text.contains("valide · valid") && !text.contains("REFUSÉE"), "{}", text);
    let (ok, text) = spoken(&["proposals", "accept", "--home", home, "--dir", pdir, &pid]);
    assert!(ok && text.contains("contresignée : entrée") && text.contains("countersigned: entry"), "{}", text);
    let (ok, text) = spoken(&["proposals", "accept", "--home", home, "--dir", pdir, &pid]);
    assert!(ok && text.contains("déjà jugée") && text.contains("already judged"), "{}", text);   // déjà jugée : la sortie est propre · already judged: a clean exit
    assert_eq!(pr::run_command("proposals", &args(&["list", "--home", home, "--dir", pdir])).unwrap(), std::process::ExitCode::SUCCESS);
    assert_eq!(pr::run_command("proposals", &args(&["collect", "--home", home, "--dir", pdir])).unwrap(), std::process::ExitCode::SUCCESS);
    let refused = pr::run_command("proposals", &args(&["reject", "--home", home, "--dir", pdir, &"0".repeat(16), "--reason", "x"])).unwrap();
    assert_ne!(refused, std::process::ExitCode::SUCCESS);    // un identifiant inconnu : la sortie dit l'échec · an unknown identifier: the exit says the failure
    assert!(pr::run_command("proposals", &args(&["reject", "--home", home, "--dir", pdir, &pid, "--reason", "x"])).is_ok());   // déjà jugée · already judged
    assert!(pr::run_command("proposals", &args(&["reject", "--home", home, "--dir", pdir, &pid])).is_err());   // sans raison · without a reason
    assert!(pr::run_command("proposals", &args(&["collect", "--home", home, "--dir", pdir])).is_ok());
    assert!(b.calls().is_empty());
    let revoked = pr::run_command("proposals", &args(&["revoke", "--home", home, "--dir", pdir, "--agent", &agent, "--reason", "done"]));
    assert!(revoked.is_ok(), "{:?}", revoked);
    assert!(pr::load_registry(&b.pdir).unwrap().get("agents").and_then(|a| a.get(&agent)).and_then(|e| e.get("revoked")).unwrap().as_obj().is_some());
    let mut j2 = b.journal();
    let types: Vec<String> = j2.entries().unwrap().iter().skip(before as usize).map(|e| str_of(e, "type")).collect();
    // l'entrée proposée, puis l'acte de contresignature ; un second accept déjà jugé n'écrit rien · the proposed entry, then the countersigning act; a second, already-judged accept writes nothing
    assert_eq!(types, [pr::ACT_REGISTERED, pr::ACT_REGISTERED, "act", pr::ACT_COUNTERSIGNED, pr::ACT_CALLS, pr::ACT_REVOKED].iter().map(|s| s.to_string()).collect::<Vec<_>>());
    assert!(j2.verify().unwrap().ok);
    j2.unlock();
    // l'agent signe par la ligne de commande · the agent signs through the command line
    let key = b.root.join("agent.seed");
    let pub_hex = pr::keygen(&key).unwrap();
    let counter = b.root.join("counter");
    assert!(pr::run_command("propose", &args(&["sign", "--key", key.to_str().unwrap(), "--agent", "a", "--seq", "1", "--type", "act"])).is_ok());
    assert!(pr::run_command("propose", &args(&["sign", "--key", key.to_str().unwrap(), "--agent", "a", "--counter", counter.to_str().unwrap(), "--type", "act", "--json", "[1]"])).is_err());   // --json tient un objet · --json holds an object
    assert!(pr::run_command("propose", &args(&["sign", "--key", key.to_str().unwrap(), "--agent", "a", "--type", "act"])).is_err());   // ni --seq ni --counter · neither --seq nor --counter
    assert!(pr::run_command("propose", &args(&["sign", "--key", key.to_str().unwrap(), "--agent", "a", "--seq", "1", "--counter", counter.to_str().unwrap(), "--type", "act"])).is_err());
    assert!(pr::run_command("propose", &args(&["keygen", "--out", key.to_str().unwrap()])).is_err());   // jamais écrasée · never overwritten
    assert!(pr::run_command("propose", &args(&["keygen", "--out"])).is_err());
    let key2 = b.root.join("agent2.seed");
    assert_eq!(pr::run_command("propose", &args(&["keygen", "--out", key2.to_str().unwrap()])).unwrap(), std::process::ExitCode::SUCCESS);
    assert!(key2.exists());
    assert_eq!(pr::run_command("propose", &args(&["sign", "--key", key.to_str().unwrap(), "--agent", "a", "--seq", "2", "--type", "act", "--json", "{\"k\":1}"])).unwrap(), std::process::ExitCode::SUCCESS);   // un objet passe · an object passes
    assert!(pr::run_command("proposals", &args(&["register", "-abc"])).unwrap_err().contains("unknown argument"));   // un drapeau inconnu se nomme · an unknown flag is named
    assert!(pr::run_command("proposals", &args(&["-"])).unwrap_err().contains("unknown subcommand"));             // le tiret seul n'est pas un drapeau · the lone hyphen is not a flag
    assert_eq!(pr::run_command("proposals", &args(&["nowhere", "--home", home])).unwrap_err(), "sous-commande inconnue · unknown subcommand nowhere");
    assert!(pr::run_command("proposals", &args(&["register", "--home"])).is_err());   // un drapeau sans valeur · a flag without a value
    assert_eq!(pub_hex.len(), 64);
}

#[test]
fn an_unreadable_state_is_refused_by_name_not_read_as_absent() {
    let b = Bench::new("unreadable-state");
    let agent = b.agent("u");
    b.register(&agent);
    assert!(pr::Queue::new(&b.pdir).intake(&b.signed(&agent, 1, obj(&[])), T0).is_ok());
    let mut perms = std::fs::metadata(b.pdir.join(pr::STATE)).unwrap().permissions();
    perms.set_mode(0o000);
    std::fs::set_permissions(b.pdir.join(pr::STATE), perms).unwrap();
    let e = pr::Queue::new(&b.pdir).intake(&b.signed(&agent, 2, obj(&[])), T0).unwrap_err();
    assert_eq!(e.reason, "state_unreadable");              // une erreur de lecture n'est pas une absence · a read error is not an absence
    let mut perms = std::fs::metadata(b.pdir.join(pr::STATE)).unwrap().permissions();
    perms.set_mode(0o600);
    std::fs::set_permissions(b.pdir.join(pr::STATE), perms).unwrap();
    assert!(pr::Queue::new(&b.pdir).intake(&b.signed(&agent, 2, obj(&[])), T0).is_ok());
}

#[test]
fn the_queue_remembers_a_nonce_across_a_lost_state_and_bounds_its_memory() {
    let b = Bench::new("nonce-memory");
    let agent = b.agent("n");
    b.register(&agent);
    let p = pr::sign(&b.seed, &agent, 1, "act", obj(&[]), "system", Some(HEX.to_string())).unwrap();
    assert!(pr::Queue::new(&b.pdir).intake(&p, T0).is_ok());
    std::fs::remove_file(b.pdir.join(pr::STATE)).unwrap();   // l'état disparu · the vanished state
    // même aléa, numéro supérieur : la file même se souvient de l'aléa · same nonce, a higher number: the queue itself remembers the nonce
    let same_nonce = pr::sign(&b.seed, &agent, 5, "act", obj(&[]), "system", Some(HEX.to_string())).unwrap();
    let e = pr::Queue::new(&b.pdir).intake(&same_nonce, T0).unwrap_err();
    assert_eq!(e.reason, "replay");
    assert!(e.sentence().contains("fresh nonce"));
    // la mémoire des aléas se borne à NONCE_MEMORY, les plus anciens quittant · the nonce memory is bounded to NONCE_MEMORY, the oldest leaving
    for i in 0..(pr::NONCE_MEMORY + 20) {
        let q = pr::sign(&b.seed, &agent, 1 + i as i64, "act", obj(&[("i", Value::Int(i as i64))]), "system", None).unwrap();
        std::fs::write(b.pdir.join(pr::PENDING).join(format!("{}.json", pr::proposal_id(&q).unwrap())), pr::canonical(&q)).unwrap();
    }
    let _ = std::fs::remove_file(b.pdir.join(pr::STATE));  // un refus ne sauve pas l'état : il peut déjà manquer · a refusal saves no state: it may already be missing
    // le recueil replie la file et sauve : la mémoire est pleine à sa borne, pas au-delà ni en deçà · the gathering folds the queue and saves: the memory is full to its bound, not beyond, not short
    let mut j = b.journal();
    pr::collect(&mut j, &b.pdir).unwrap();
    j.unlock();
    let folded = b.state().get("agents").and_then(|a| a.get(&agent)).and_then(|a| a.get("nonces")).and_then(|v| match v { Value::Arr(x) => Some(x.len()), _ => None });
    assert_eq!(folded, Some(pr::NONCE_MEMORY));
    let mut queue = pr::Queue::new(&b.pdir);
    assert!(queue.intake(&pr::sign(&b.seed, &agent, 10_000, "act", obj(&[]), "system", None).unwrap(), T0).is_ok());
    let st = b.state();
    let nonces = st.get("agents").and_then(|a| a.get(&agent)).and_then(|a| a.get("nonces")).and_then(|v| match v { Value::Arr(x) => Some(x.len()), _ => None }).unwrap();
    assert_eq!(nonces, pr::NONCE_MEMORY);
    let last_seq = st.get("agents").and_then(|a| a.get(&agent)).and_then(|a| a.get("last_seq")).and_then(|v| v.as_int()).unwrap();
    assert_eq!(last_seq, 10_000);                           // le repli lit le plus grand numéro de la file · the fallback reads the queue's greatest number
}

#[test]
fn the_queue_waits_for_its_lock_and_takes_it_when_released() {
    let b = Bench::new("lock-wait");
    let agent = b.agent("lk");
    b.register(&agent);
    let lock_path = b.pdir.join(pr::LOCK);
    let holder = std::thread::spawn(move || {
        let fd = std::fs::OpenOptions::new().read(true).write(true).create(true).open(&lock_path).unwrap();
        fs2::FileExt::lock_exclusive(&fd).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(1200));
        let _ = fs2::FileExt::unlock(&fd);
    });
    std::thread::sleep(std::time::Duration::from_millis(200));   // le temps que le porteur tienne · time for the holder to hold
    let started = std::time::Instant::now();
    let c = pr::Queue::new(&b.pdir).intake(&b.signed(&agent, 1, obj(&[])), T0);
    let waited = started.elapsed();
    holder.join().unwrap();
    assert_eq!(c.unwrap().get("ok"), Some(&Value::Bool(true)));   // la file attend le porteur, puis prend le verrou · the queue waits for the holder, then takes the lock
    assert!(waited >= std::time::Duration::from_millis(700), "{:?}", waited);
}
