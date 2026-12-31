//! La voie d'écriture gouvernée, au harnais Rust : la file des propositions sous ses contrôles —
//! schéma canonique versionné jamais réparé, signature à la clé inscrite, agent inconnu ou révoqué,
//! types, flux et bornes de charge, rejeu par numéro et par aléa (l'état perdu, la file se souvient),
//! quotas horaires et borne de la file, journal des appels borné qui ferme la file, contresignature et
//! refus du porteur, recueil au journal signé, état coupé dit et rené. Puis la seconde tranche : la clef
//! de la file fondée au coffre et reçue par descripteur hérité, les fichiers scellés, le quota par
//! lancement et son bilan, la file en clair scellée au `register`, la purge des jugés seuls, le
//! signataire distinct, les manifestes de témoins et l'équivocation. Miroir des épreuves Python
//! (`triade/tests/test_mcp_write.py`), écrit pour que la passe de mutation de `proposals.rs` et de
//! `mcp.rs` lise un verdict et non un silence.
//!
//! The governed write route, in the Rust harness: the proposals queue under its controls — a versioned
//! canonical schema never repaired, the signature at the registered key, an unknown or revoked agent,
//! types, streams and payload bounds, replay by sequence and by nonce (the state lost, the queue
//! remembers), hourly quotas and the queue's bound, a bounded call log that closes the queue, the
//! holder's countersignature and refusal, the gathering into the signed journal, a cut state told and
//! reborn. Then the second tranche: the queue key founded at the vault and received by an inherited
//! descriptor, the sealed files, the quota per launch and its balance, a clear queue sealed at
//! `register`, the purge of the judged alone, the distinct signer, the witnesses' manifests and the
//! equivocation. A mirror of the Python trials, written so that the mutation pass over `proposals.rs`
//! and `mcp.rs` reads a verdict and not a silence.

use std::collections::BTreeSet;
use std::fs::{read_dir, File, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use triade_rs::json::{parse_json, Value};
use triade_rs::mcp::Server;
use triade_rs::primitives::{ed25519_publickey, ed25519_verify, sha256};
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
    key: [u8; 32],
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
        let key = pr::found_queue_key(&home).unwrap();   // la clef de la file naît au coffre avant tout serveur · the queue key is born at the vault before any server
        let kpath = root.join("k.seed");
        let pub_hex = pr::keygen(&kpath).unwrap();
        let seed = pr::read_key(&kpath).unwrap();
        Bench { root, home, pdir, key, seed, pub_hex }
    }

    /// La file, à sa clef et au quota par défaut · the queue, at its key and the default quota.
    fn queue(&self) -> pr::Queue {
        pr::Queue::new(&self.pdir, &self.key, pr::SESSION_QUOTA).unwrap()
    }

    /// Un lancement du serveur sur la file · a launch of the server over the queue.
    fn server(&self) -> Server {
        Server::new(&self.home, "en", Some(&self.pdir), pr::SESSION_QUOTA).unwrap()
    }

    /// Le scellement d'une proposition, tel que le serveur l'écrirait · a proposal's sealing, as the server would write it.
    fn seal(&self, p: &Value) -> Vec<u8> {
        pr::seal_queue(&self.key, pr::canonical(p).as_bytes()).unwrap()
    }

    /// Les noms des jugés · the judged ones' names.
    fn done(&self) -> Vec<String> {
        let mut names: Vec<String> = read_dir(self.pdir.join(pr::DONE)).unwrap().flatten().map(|e| e.file_name().to_string_lossy().to_string()).collect();
        names.sort();
        names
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
    let mut closed = Server::new(&b.home, "en", None, pr::SESSION_QUOTA).unwrap();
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
    assert!(Server::new(&b.home, "en", Some(&nowhere), pr::SESSION_QUOTA).is_err());
    assert!(!nowhere.exists());                             // le lancement ne fonde jamais le dossier · the launch never founds the directory
    std::fs::set_permissions(&b.pdir, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(pr::check_dir(&b.pdir).unwrap_err().reason, "bad_mode");
    assert!(Server::new(&b.home, "en", Some(&b.pdir), pr::SESSION_QUOTA).is_err());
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
    let mut srv = b.server();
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
    let mut q = b.queue();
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
    let blob = std::fs::read(&path).unwrap();
    assert_eq!(&blob[..pr::QUEUE_MAGIC.len()], pr::QUEUE_MAGIC);   // en-tête, aléa, chiffre et scellement · header, nonce, ciphertext and seal
    assert_eq!(blob.len(), pr::QUEUE_MAGIC.len() + pr::NONCE_BYTES + pr::canonical(&p).len() + 16);
    assert_eq!(pr::open_queue(&b.key, &blob).unwrap(), pr::canonical(&p).as_bytes());   // la forme canonique, au byte, sous le scellement · the canonical form, to the byte, under the seal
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
    let mut q = b.queue();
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
    let mut q = b.queue();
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
    let listed: Vec<Value> = pr::list_pending(&b.pdir, &b.key).unwrap().into_iter().filter(|x| str_of(x, "id") == pid).collect();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].get("valid"), Some(&Value::Bool(false)));
    let mut j = b.journal();
    assert_eq!(pr::accept(&mut j, &b.pdir, &pid, &b.key).unwrap_err().reason, "refused");
    j.unlock();
    // réinscrite, la clé neuve seule passe · registered again, the new key alone passes
    pr::register(&b.pdir, &agent, &other_pub, None, None, pr::QUOTA_ENTRIES_PER_HOUR, pr::QUOTA_BYTES_PER_HOUR, pr::QUOTA_MAX_PAYLOAD, true).unwrap();
    let mut q = b.queue();
    assert!(q.intake(&pr::sign(&other_seed, &agent, 10, "act", obj(&[("n", Value::Int(10))]), "system", None).unwrap(), T0).is_ok());
    assert_eq!(q.intake(&pr::sign(&b.seed, &agent, 11, "act", obj(&[("n", Value::Int(11))]), "system", None).unwrap(), T0).unwrap_err().reason, "bad_signature");
}

#[test]
fn types_streams_and_payload_bounds_are_enforced() {
    let b = Bench::new("bounds");
    pr::register(&b.pdir, "a2", &b.pub_hex, Some("note,act"), Some("work"), pr::QUOTA_ENTRIES_PER_HOUR, pr::QUOTA_BYTES_PER_HOUR, 40, false).unwrap();
    let mut q = b.queue();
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
    let mut q = b.queue();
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
    assert_eq!(b.queue().intake(&p, T0).unwrap_err().reason, "replay");
    std::fs::remove_file(b.pdir.join(pr::STATE)).unwrap();
    assert_eq!(b.queue().intake(&p, T0).unwrap_err().reason, "replay");
    let mut fresh = b.queue();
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
    assert!(b.queue().intake(&s("q", 1, 1), T0).is_ok());
    assert!(b.queue().intake(&s("q", 2, 2), T0).is_ok());
    let e = b.queue().intake(&s("q", 3, 3), T0).unwrap_err();
    assert_eq!(e.reason, "quota");
    assert!(e.sentence().contains("2 entries in the hour"));
    assert!(b.queue().intake(&s("q", 3, 3), T0 + pr::HOUR).is_ok());         // la fenêtre close à l'heure exacte · the window closes at the exact hour
    assert!(b.queue().intake(&s("q", 4, 3), T0 + pr::HOUR).is_ok());         // la seconde de l'heure neuve · the second of the new hour
    assert_eq!(b.queue().intake(&s("q", 5, 3), T0 + pr::HOUR).unwrap_err().reason, "quota");
    assert!(b.queue().intake(&s("q", 5, 3), T0 + 2 * pr::HOUR).is_ok());     // la fenêtre close encore · the window closed again
    pr::register(&b.pdir, "b", &b.pub_hex, None, None, 100, 10, pr::QUOTA_MAX_PAYLOAD, false).unwrap();
    assert!(b.queue().intake(&s("b", 1, 1), T0).is_ok());
    let e = b.queue().intake(&s("b", 2, 2), T0).unwrap_err();
    assert_eq!(e.reason, "quota");
    assert!(e.sentence().contains("bytes in the hour"));
    assert!(b.queue().intake(&s("b", 2, 2), T0 + pr::HOUR + 1).is_ok());
    // le quota d'octets à l'octet près : vingt octets canoniques exactement passent, vingt-et-un non · the bytes quota to the byte: exactly twenty canonical bytes pass, twenty-one do not
    pr::register(&b.pdir, "exact", &b.pub_hex, None, None, 100, 20, pr::QUOTA_MAX_PAYLOAD, false).unwrap();
    let seven = pr::sign(&b.seed, "exact", 1, "note", obj(&[("n", Value::Int(1))]), "system", None).unwrap();
    let thirteen = pr::sign(&b.seed, "exact", 2, "note", obj(&[("n", Value::Int(1)), ("m", Value::Int(2))]), "system", None).unwrap();
    assert_eq!((pr::payload_bytes(&seven), pr::payload_bytes(&thirteen)), (Ok(7), Ok(13)));
    assert!(b.queue().intake(&seven, T0).is_ok());
    assert!(b.queue().intake(&thirteen, T0).is_ok());
    let one_more = pr::sign(&b.seed, "exact", 3, "note", obj(&[("k", Value::Int(1))]), "system", None).unwrap();
    assert_eq!(b.queue().intake(&one_more, T0).unwrap_err().reason, "quota");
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
    let e = b.queue().intake(&over, T0).unwrap_err();
    assert_eq!(e.reason, "queue_full");
    assert!(e.sentence().contains("proposals list"));
    std::fs::remove_file(b.pdir.join(pr::PENDING).join("pad-00000.json")).unwrap();
    assert!(b.queue().intake(&within, T0).is_ok());   // un de moins : la dernière place se prend · one fewer: the last place is taken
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
    assert!(b.queue().intake(&over, T0).is_ok());
    let fd = OpenOptions::new().write(true).open(&big).unwrap();
    fd.set_len(pr::MAX_PENDING_BYTES - others() - size_of(&within) + 1).unwrap();   // un octet de trop · one byte too many
    drop(fd);
    let e = b.queue().intake(&within, T0).unwrap_err();
    assert_eq!(e.reason, "queue_full");
    std::fs::remove_file(&big).unwrap();
    assert!(b.queue().intake(&within, T0).is_ok());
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
    let mut q = b.queue();
    assert!(q.intake(&b.signed(&agent, 1, obj(&[("a", Value::Int(1))])), T0).is_ok());
    assert!(b.pdir.join(pr::REFUSALS_OLD).exists());       // pleine : la génération tourne · full: the generation rotates
    assert!(std::fs::metadata(b.pdir.join(pr::REFUSALS)).unwrap().len() < pr::REFUSALS_ROTATE_BYTES);
    assert_eq!(b.calls().len(), 2);                         // les deux générations se lisent · both generations read
    std::fs::write(b.pdir.join(pr::REFUSALS), &pad).unwrap();
    let e = q.intake(&b.signed(&agent, 2, obj(&[("a", Value::Int(2))])), T0).unwrap_err();
    assert_eq!(e.reason, "log_full");                       // deux générations non recueillies : la file se ferme · two ungathered generations: the queue closes
    assert_eq!(b.pending().len(), 1);                       // nulle acceptation sans trace · no acceptance without a trace
    let mut j = b.journal();
    let r = pr::collect(&mut j, &b.pdir, &b.key).unwrap();
    j.unlock();
    assert_eq!(r.get("calls").and_then(|v| v.as_int()), Some(2));
    assert_eq!(r.get("acts").and_then(|v| v.as_int()), Some(1));
    assert_eq!(std::fs::metadata(b.pdir.join(pr::REFUSALS)).unwrap().len(), 0);
    assert!(!b.pdir.join(pr::REFUSALS_OLD).exists());
    assert!(b.queue().intake(&b.signed(&agent, 3, obj(&[("b", Value::Int(3))])), T0).is_ok());   // recueilli, la file rouverte · gathered, the queue reopens
    assert_eq!(b.pending().len(), 2);
    // le recueil nettoie l'état de ses fenêtres closes · the gathering clears the state of its closed windows
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
    let fresh = b.signed(&agent, 4, obj(&[("fresh", Value::Bool(true))]));
    assert!(b.queue().intake(&fresh, now).is_ok());
    // la dernière entrée porte une fenêtre close depuis trois heures : seule la paie d'admission ne l'a pas encore filtrée · the last entry carries a window closed for three hours: the intake's own filter has not yet dropped it
    let old = b.signed(&agent, 5, obj(&[("old", Value::Bool(true))]));
    assert!(b.queue().intake(&old, now - 3 * pr::HOUR).is_ok());
    let before_collect: Vec<i64> = b.state().get("agents").and_then(|a| a.get(&agent)).and_then(|a| a.get("window")).and_then(|w| match w { Value::Arr(x) => Some(x.iter().filter_map(|e| match e { Value::Arr(w) => w[0].as_int(), _ => None }).collect()), _ => None }).unwrap();
    assert!(before_collect.contains(&(now - 3 * pr::HOUR)), "{:?}", before_collect);
    let mut j = b.journal();
    pr::collect(&mut j, &b.pdir, &b.key).unwrap();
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
    let mut q = b.queue();
    assert!(q.intake(&p, T0).is_ok());
    let listed = pr::list_pending(&b.pdir, &b.key).unwrap();
    let mine = listed.iter().find(|x| str_of(x, "id") == pid).unwrap();
    assert_eq!(mine.get("valid"), Some(&Value::Bool(true)));
    assert_eq!(mine.get("payload_bytes").and_then(|v| v.as_int()), Some(pr::payload_bytes(&p).unwrap() as i64));
    assert!(mine.get("payload").is_none());                 // la charge ne se relit pas en liste · the payload is not re-read in the list
    assert_eq!(canonical_of(mine).matches("\"id\"").count(), 1, "{}", canonical_of(mine));   // une seule clé `id` · one `id` key alone
    let r = pr::accept(&mut j, &b.pdir, &pid, &b.key).unwrap();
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
    let again = pr::accept(&mut j, &b.pdir, &pid, &b.key).unwrap();
    assert_eq!((str_of(&again, "status"), str_of(&again, "act"), again.get("act_seq").and_then(|v| v.as_int())), ("already_judged".to_string(), pr::ACT_COUNTERSIGNED.to_string(), Some(before + 2)));
    assert_eq!(str_of(&pr::reject(&mut j, &b.pdir, &pid, "trop tard", &b.key).unwrap(), "status"), "already_judged");
    assert_eq!(j.verify().unwrap().head_seq, before + 2);
    // un refus motivé entre au journal · a motivated refusal enters the journal
    let p2 = b.signed(&agent, 2, obj(&[("brouillon", Value::Bool(true))]));
    let pid2 = pr::proposal_id(&p2).unwrap();
    assert!(q.intake(&p2, T0).is_ok());
    let r = pr::reject(&mut j, &b.pdir, &pid2, "hors périmètre", &b.key).unwrap();
    let act2 = j.entries().unwrap().into_iter().filter(|e| str_of(e, "type") == pr::ACT_REJECTED).last().unwrap();
    assert_eq!(r.get("act_seq").and_then(|v| v.as_int()), act2.get("seq").and_then(|v| v.as_int()));
    assert_eq!(str_of(act2.get("payload").unwrap(), "reason"), "hors périmètre");
    assert!(b.pdir.join(pr::DONE).join(format!("{}.json", pid2)).exists());
    assert_eq!(pr::reject(&mut j, &b.pdir, &pid2, "", &b.key).unwrap_err().reason, "bad_reason");
    assert_eq!(pr::reject(&mut j, &b.pdir, &pid2, &"é".repeat(513), &b.key).unwrap_err().reason, "bad_reason");
    // un identifiant inconnu, un nom qui n'en est pas un · an unknown identifier, a name that is not one
    assert_eq!(pr::accept(&mut j, &b.pdir, &"0".repeat(16), &b.key).unwrap_err().reason, "no_such_proposal");
    assert_eq!(pr::accept(&mut j, &b.pdir, "../agents", &b.key).unwrap_err().reason, "no_such_proposal");
    assert_eq!(pr::accept(&mut j, &b.pdir, "zz", &b.key).unwrap_err().reason, "no_such_proposal");
    // un fichier de la file altéré ne se contresigne pas : il se refuse et reste · an altered file of the queue is not countersigned: it is refused and stays
    let p3 = b.signed(&agent, 3, obj(&[("x", Value::Int(1))]));
    let pid3 = pr::proposal_id(&p3).unwrap();
    assert!(q.intake(&p3, T0).is_ok());
    // ... scellé à la clef de la file, comme le serveur l'aurait écrit · sealed at the queue key, as the server would have written it
    std::fs::write(b.pdir.join(pr::PENDING).join(format!("{}.json", pid3)), b.seal(&with(&p3, "payload", obj(&[("x", Value::Int(2))])))).unwrap();
    let e = pr::accept(&mut j, &b.pdir, &pid3, &b.key).unwrap_err();
    assert!(e.sentence().contains("does not hold the proposal its name announces"), "{}", e.sentence());
    assert!(b.pdir.join(pr::PENDING).join(format!("{}.json", pid3)).exists());
    // un fichier en clair, ou altéré, ne s'ouvre pas : nommé, et jamais contresigné · a clear, or altered, file does not open: named, and never countersigned
    std::fs::write(b.pdir.join(pr::PENDING).join(format!("{}.json", pid3)), pr::canonical(&p3)).unwrap();
    let e = pr::accept(&mut j, &b.pdir, &pid3, &b.key).unwrap_err();
    assert_eq!(e.reason, "ciphertext_bad");
    assert!(e.detail.contains("not a sealed queue file"), "{}", e.sentence());
    let mut raw = b.seal(&p3);
    let last = raw.len() - 1;
    raw[last] ^= 1;                                         // un octet du scellement basculé · one sealing byte flipped
    std::fs::write(b.pdir.join(pr::PENDING).join(format!("{}.json", pid3)), raw).unwrap();
    let e = pr::accept(&mut j, &b.pdir, &pid3, &b.key).unwrap_err();
    assert_eq!(e.reason, "ciphertext_bad");
    assert!(e.detail.contains("does not open at the queue key"), "{}", e.sentence());
    assert_eq!(j.verify().unwrap().head_seq, before + 3);  // rien n'entra au journal d'un fichier qui ne s'ouvre pas · nothing entered the journal of a file that does not open
    // la borne même passe : cinq cent douze caractères · the very bound passes: five hundred and twelve characters
    let p_bound = b.signed(&agent, 30, obj(&[("at", Value::Str("bound".into()))]));
    let pid_bound = pr::proposal_id(&p_bound).unwrap();
    assert!(q.intake(&p_bound, T0).is_ok());
    let r = pr::reject(&mut j, &b.pdir, &pid_bound, &"é".repeat(512), &b.key).unwrap();
    assert_eq!(str_of(&r, "status"), "rejected");
    // le recueil entre au journal signé, par actes bornés · the gathering enters the signed journal, in bounded acts
    let n_calls = b.calls().len();
    assert!(n_calls > 2);
    let head_before_collect = j.verify().unwrap().head_seq;
    let r = pr::collect(&mut j, &b.pdir, &b.key).unwrap();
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
    assert!(b.queue().intake(&p, T0).is_ok());
    std::fs::write(b.pdir.join(pr::STATE), b"{\"v\": 1, \"agents\": {\"").unwrap();   // une sauvegarde coupée · a cut save
    let mut fresh = b.queue();
    let e = fresh.intake(&b.signed(&agent, 2, obj(&[("s", Value::Int(2))])), T0).unwrap_err();
    assert_eq!(e.reason, "state_unreadable");
    assert!(e.sentence().contains("collect"));
    assert_eq!(b.pending().len(), 1);
    std::fs::write(b.pdir.join(pr::STATE), b"{\"v\": 2, \"agents\": {}}").unwrap();   // une version inconnue · an unknown version
    assert_eq!(b.queue().intake(&b.signed(&agent, 2, obj(&[("s", Value::Int(2))])), T0).unwrap_err().reason, "state_unreadable");
    std::fs::write(b.pdir.join(pr::STATE), b"{\"v\": 1, \"agents\": {\"").unwrap();
    let mut j = b.journal();
    pr::collect(&mut j, &b.pdir, &b.key).unwrap();
    j.unlock();
    let mut fresh = b.queue();
    assert_eq!(fresh.intake(&p, T0).unwrap_err().reason, "replay");   // renaît de la file : le rejeu se voit toujours · reborn from the queue: the replay is still seen
    assert!(fresh.intake(&b.signed(&agent, 2, obj(&[("s", Value::Int(2))])), T0).is_ok());
    // un état disparu renaît sans dommage · a vanished state is reborn unhurt
    std::fs::remove_file(b.pdir.join(pr::STATE)).unwrap();
    assert_eq!(b.queue().intake(&p, T0).unwrap_err().reason, "replay");
    // l'état renaît à l'écriture suivante, au mode 0600 · the state is reborn at the next write, at mode 0600
    assert!(b.queue().intake(&b.signed(&agent, 3, obj(&[])), T0).is_ok());
    assert_eq!(std::fs::metadata(b.pdir.join(pr::STATE)).unwrap().permissions().mode() & 0o777, 0o600);
    std::fs::set_permissions(b.pdir.join(pr::STATE), std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(b.queue().intake(&b.signed(&agent, 4, obj(&[])), T0).is_ok());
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
    assert_eq!(pr::list_pending(&b.pdir, &b.key).unwrap_err().reason, "registry_unreadable");
}

// ------------------------------------------------------------------------------------------ la liste et la relecture · the list and the re-reading
#[test]
fn list_pending_marks_unreadable_files_and_files_that_do_not_match_their_name() {
    let b = Bench::new("list");
    let agent = b.agent("l");
    b.register(&agent);
    let p = b.signed(&agent, 1, obj(&[("n", Value::Int(1))]));
    let pid = pr::proposal_id(&p).unwrap();
    assert!(b.queue().intake(&p, T0).is_ok());
    std::fs::write(b.pdir.join(pr::PENDING).join("not-an-id.json"), b"{").unwrap();
    let listed = pr::list_pending(&b.pdir, &b.key).unwrap();
    assert_eq!(listed.len(), 2);
    let unreadable = listed.iter().find(|x| str_of(x, "file") == "not-an-id.json").unwrap();
    assert_eq!(unreadable.get("valid"), Some(&Value::Bool(false)));
    assert!(str_of(unreadable, "why").starts_with("unreadable: ciphertext_bad: not a sealed queue file"), "{}", str_of(unreadable, "why"));   // en clair : illisible sous le scellement · in the clear: unreadable under the seal
    assert!(unreadable.get("id").is_none(), "{:?}", canonical_of(unreadable));   // sans identifiant, comme la référence · no identifier, as the reference
    assert_eq!(canonical_of(unreadable).matches("\"id\"").count(), 0);
    assert!(unreadable.get("countersigned").is_none(), "{:?}", canonical_of(unreadable));   // un fichier illisible ne se dit pas contresigné · an unreadable file is not told countersigned
    // un fichier qui ne tient pas la proposition que son nom annonce · a file that does not hold the proposal its name announces
    let other = b.signed(&agent, 2, obj(&[("n", Value::Int(2))]));
    std::fs::write(b.pdir.join(pr::PENDING).join(format!("{}.json", pid)), b.seal(&other)).unwrap();
    let e = pr::read_proposal(&b.pdir, &pid, &b.key).unwrap_err();
    assert_eq!(e.reason, "bad_schema");
    assert!(e.sentence().contains("does not hold the proposal its name announces"));
    std::fs::write(b.pdir.join(pr::PENDING).join(format!("{}.json", pid)), b"\xff\xfe").unwrap();
    assert_eq!(pr::read_proposal(&b.pdir, &pid, &b.key).unwrap_err().reason, "ciphertext_bad");   // un fichier altéré, en clair : nommé · an altered, clear file: named
    std::fs::write(b.pdir.join(pr::PENDING).join(format!("{}.json", pid)), b.seal(&other)).unwrap();
    assert_eq!(pr::read_proposal(&b.pdir, "zz", &b.key).unwrap_err().reason, "no_such_proposal");
    let mut j = b.journal();
    assert_eq!(pr::accept(&mut j, &b.pdir, &pid, &b.key).unwrap_err().reason, "bad_schema");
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
    let mut srv = b.server();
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
    let mut srv = b.server();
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
    assert!(b.queue().intake(&b.signed(&agent, 1, obj(&[])), T0).is_ok());
    // un état aux champs mal formés : des fenêtres d'un, de trois éléments ou sans entier, des aléas qui n'en sont pas, un numéro qui n'en est pas un ·
    // a state with malformed fields: windows of one, of three elements or without an integer, nonces that are not, a number that is not one
    let window = Value::Arr(vec![Value::Arr(vec![Value::Int(1)]), Value::Arr(vec![Value::Int(2), Value::Int(3), Value::Int(4)]), Value::Arr(vec![Value::Str("a".into()), Value::Int(1)]), Value::Arr(vec![Value::Int(5)]), Value::Int(7)]);
    let nonces = Value::Arr(vec![Value::Int(1), Value::Str("keep".into()), Value::Null]);
    let entry = obj(&[("last_seq", Value::Str("not-a-number".into())), ("nonces", nonces), ("window", window)]);
    let agents = Value::Obj(vec![(agent.clone(), entry)]);
    let malformed = obj(&[("v", Value::Int(1)), ("agents", agents)]);
    std::fs::write(b.pdir.join(pr::STATE), triade_rs::json::canonical_json(&malformed)).unwrap();
    let mut q = b.queue();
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
    let mut q = b.queue();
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
    assert!(b.queue().intake(&b.signed(&agent, 1, obj(&[])), T0).is_ok());
    let mut perms = std::fs::metadata(b.pdir.join(pr::STATE)).unwrap().permissions();
    perms.set_mode(0o000);
    std::fs::set_permissions(b.pdir.join(pr::STATE), perms).unwrap();
    let e = b.queue().intake(&b.signed(&agent, 2, obj(&[])), T0).unwrap_err();
    assert_eq!(e.reason, "state_unreadable");              // une erreur de lecture n'est pas une absence · a read error is not an absence
    let mut perms = std::fs::metadata(b.pdir.join(pr::STATE)).unwrap().permissions();
    perms.set_mode(0o600);
    std::fs::set_permissions(b.pdir.join(pr::STATE), perms).unwrap();
    assert!(b.queue().intake(&b.signed(&agent, 2, obj(&[])), T0).is_ok());
}

#[test]
fn the_queue_remembers_a_nonce_across_a_lost_state_and_bounds_its_memory() {
    let b = Bench::new("nonce-memory");
    let agent = b.agent("n");
    b.register(&agent);
    let p = pr::sign(&b.seed, &agent, 1, "act", obj(&[]), "system", Some(HEX.to_string())).unwrap();
    assert!(b.queue().intake(&p, T0).is_ok());
    std::fs::remove_file(b.pdir.join(pr::STATE)).unwrap();   // l'état disparu · the vanished state
    // même aléa, numéro supérieur : la file même se souvient de l'aléa · same nonce, a higher number: the queue itself remembers the nonce
    let same_nonce = pr::sign(&b.seed, &agent, 5, "act", obj(&[]), "system", Some(HEX.to_string())).unwrap();
    let e = b.queue().intake(&same_nonce, T0).unwrap_err();
    assert_eq!(e.reason, "replay");
    assert!(e.sentence().contains("fresh nonce"));
    // la mémoire des aléas se borne à NONCE_MEMORY, les plus anciens quittant · the nonce memory is bounded to NONCE_MEMORY, the oldest leaving
    for i in 0..(pr::NONCE_MEMORY + 20) {
        let q = pr::sign(&b.seed, &agent, 1 + i as i64, "act", obj(&[("i", Value::Int(i as i64))]), "system", None).unwrap();
        std::fs::write(b.pdir.join(pr::PENDING).join(format!("{}.json", pr::proposal_id(&q).unwrap())), b.seal(&q)).unwrap();   // scellé, comme le serveur l'écrirait · sealed, as the server would write it
    }
    let _ = std::fs::remove_file(b.pdir.join(pr::STATE));  // un refus ne sauve pas l'état : il peut déjà manquer · a refusal saves no state: it may already be missing
    // le recueil replie la file et sauve : la mémoire est pleine à sa borne, pas au-delà ni en deçà · the gathering folds the queue and saves: the memory is full to its bound, not beyond, not short
    let mut j = b.journal();
    pr::collect(&mut j, &b.pdir, &b.key).unwrap();
    j.unlock();
    let folded = b.state().get("agents").and_then(|a| a.get(&agent)).and_then(|a| a.get("nonces")).and_then(|v| match v { Value::Arr(x) => Some(x.len()), _ => None });
    assert_eq!(folded, Some(pr::NONCE_MEMORY));
    let mut queue = b.queue();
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
    let c = b.queue().intake(&b.signed(&agent, 1, obj(&[])), T0);
    let waited = started.elapsed();
    holder.join().unwrap();
    assert_eq!(c.unwrap().get("ok"), Some(&Value::Bool(true)));   // la file attend le porteur, puis prend le verrou · the queue waits for the holder, then takes the lock
    assert!(waited >= std::time::Duration::from_millis(700), "{:?}", waited);
}

// ========================================================================================== la seconde tranche · the second tranche
/// Une clé de signataire neuve, dans le bac · a fresh signer's key, in the sandbox.
fn new_key(b: &Bench, name: &str) -> ([u8; 32], String) {
    let path = b.root.join(name);
    let pub_hex = pr::keygen(&path).unwrap();
    (pr::read_key(&path).unwrap(), pub_hex)
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(sha256(data))
}

fn mode_of(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

fn args_of(a: &[&str]) -> Vec<String> {
    a.iter().map(|s| s.to_string()).collect()
}

/// Le binaire sur sa sortie : (sortie propre, sortie standard, erreur standard) · the binary on its output: (clean exit, stdout, stderr).
fn binary(a: &[&str]) -> (bool, String, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_triade-rs")).args(a).output().unwrap();
    (o.status.success(), String::from_utf8(o.stdout).unwrap(), String::from_utf8(o.stderr).unwrap())
}

/// Le serveur sur un vrai tuyau, la clef de la file au coffre : les trames en entrée, (code, sortie, erreur) · the server over a
/// real pipe, the queue key at the vault: the frames in, (code, stdout, stderr).
fn over_pipe(b: &Bench, extra: &[&str], frames: &[Value]) -> (i32, String, String) {
    let mut input = String::new();
    for f in frames {
        input.push_str(&triade_rs::json::canonical_json(f));
        input.push('\n');
    }
    let mut child = Command::new(env!("CARGO_BIN_EXE_triade-rs"))
        .args(["serve-mcp", "--home"]).arg(&b.home).arg("--proposals").arg(&b.pdir).args(extra)
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    child.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
    let o = child.wait_with_output().unwrap();
    (o.status.code().unwrap_or(-1), String::from_utf8(o.stdout).unwrap(), String::from_utf8(o.stderr).unwrap())
}

/// Le serveur sur un vrai tuyau, la clef de la file passée par un descripteur hérité : le lanceur (`bash`) ouvre le fichier de
/// la clef sur l'entrée `3`, la variable d'environnement la nomme · the server over a real pipe, the queue key passed by an
/// inherited descriptor: the launcher (`bash`) opens the key's file on entry `3`, the environment variable names it.
fn over_pipe_with_fd(b: &Bench, key_file: &Path, extra: &[&str], frames: &[Value]) -> (i32, String, String) {
    let mut input = String::new();
    for f in frames {
        input.push_str(&triade_rs::json::canonical_json(f));
        input.push('\n');
    }
    let mut child = Command::new("bash")
        .args(["-c", "exec 3<\"$1\"; shift; exec \"$@\"", "_"])
        .arg(key_file).arg(env!("CARGO_BIN_EXE_triade-rs")).args(["serve-mcp", "--home"]).arg(&b.home).arg("--proposals").arg(&b.pdir).args(extra)
        .env(pr::QUEUE_KEY_FD_ENV, "3")
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().expect("bash est au lanceur · bash is at the launcher");
    child.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
    let o = child.wait_with_output().unwrap();
    (o.status.code().unwrap_or(-1), String::from_utf8(o.stdout).unwrap(), String::from_utf8(o.stderr).unwrap())
}

fn propose_frame(_b: &Bench, id: i64, p: &Value) -> Value {
    meta("tools/call", id, obj(&[("name", Value::Str("entry_propose".into())), ("arguments", obj(&[("proposal", p.clone())]))]))
}

// ------------------------------------------------------------------------------------------ la clef de la file · the queue key
#[test]
fn the_queue_key_is_born_by_the_holder_and_the_server_refuses_without_it() {
    let b = Bench::new("queue-key");
    let path = pr::queue_key_path(&b.home);
    assert_eq!(path, b.home.join("keys").join("queue.key"));
    assert_eq!((mode_of(&path), std::fs::metadata(&path).unwrap().len()), (0o600, 32));
    assert_eq!(std::fs::read(&path).unwrap(), b.key.to_vec());
    assert_eq!(pr::found_queue_key(&b.home).unwrap(), b.key);       // posée, elle se lit, jamais ne se remplace · laid, it is read, never replaced
    assert_eq!(std::fs::read(&path).unwrap(), b.key.to_vec());
    // un domicile sans coffre : le coffre naît en 0700, la clef en 0600, à la création exclusive · a home without a vault: the vault is born 0700, the key 0600, by exclusive creation
    let fresh = b.root.join("fresh-home");
    let k2 = pr::found_queue_key(&fresh).unwrap();
    assert_eq!(k2.len(), 32);
    assert_ne!(k2, b.key);
    assert_eq!((mode_of(&fresh.join("keys")), mode_of(&pr::queue_key_path(&fresh))), (0o700, 0o600));
    // absente : le serveur se refuse au lancement, et nomme le geste qui la fonde · absent: the server refuses at launch, and names the gesture founding it
    let away = b.root.join("queue.key.away");
    std::fs::rename(&path, &away).unwrap();
    let e = Server::new(&b.home, "en", Some(&b.pdir), pr::SESSION_QUOTA).err().unwrap();
    assert!(e.starts_with("no_queue_key: "), "{}", e);
    assert!(e.ends_with(&format!("{}: No such file or directory — 'triade proposals register' founds it", path.display())), "{}", e);
    // trop courte : nommée · too short: named
    std::fs::write(&path, [0u8; 31]).unwrap();
    let e = pr::load_queue_key(&b.home).unwrap_err();
    assert_eq!((e.reason.clone(), e.detail.clone()), ("bad_queue_key".to_string(), format!("the queue key {} must hold 32 bytes, not 31", path.display())));
    // trop ouverte : nommée ; 0600 ou plus strict passe · too open: named; 0600 or stricter passes
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    std::fs::write(&path, b.key).unwrap();
    let e = pr::load_queue_key(&b.home).unwrap_err();
    assert_eq!(e.reason, "bad_queue_key");
    assert_eq!(e.detail, format!("the queue key {} must bear mode 0600 or stricter", path.display()));
    for m in [0o640, 0o604, 0o666] {
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(m)).unwrap();
        assert_eq!(pr::load_queue_key(&b.home).unwrap_err().reason, "bad_queue_key", "{:o}", m);
    }
    for m in [0o600, 0o400] {
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(m)).unwrap();
        assert_eq!(pr::load_queue_key(&b.home).unwrap(), b.key, "{:o}", m);
    }
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(pr::load_queue_key(&b.home).unwrap(), b.key);
    // une clef d'une autre longueur passée à la file : nommée · a key of another length given to the queue: named
    assert_eq!(pr::Queue::new(&b.pdir, &[0u8; 16], pr::SESSION_QUOTA).err().unwrap().detail, "a queue key is 32 bytes");
    assert_eq!(pr::Queue::new(&b.pdir, &[0u8; 33], pr::SESSION_QUOTA).err().unwrap().reason, "bad_queue_key");
    // la ligne de commande juge pareil : sans clef, `list` se refuse ; `register` la fonde · the command line judges alike: without the key, `list` refuses; `register` founds it
    let home = b.home.to_str().unwrap();
    let pdir = b.pdir.to_str().unwrap();
    std::fs::remove_file(&path).unwrap();
    let e = pr::run_command("proposals", &args_of(&["list", "--home", home, "--dir", pdir])).unwrap_err();
    assert!(e.starts_with("no_queue_key: ") && e.contains("'triade proposals register' founds it"), "{}", e);
    let r = pr::run_command("proposals", &args_of(&["register", "--home", home, "--dir", pdir, "--agent", "founder", "--pubkey", &b.pub_hex])).unwrap();
    assert_eq!(r, ExitCode::SUCCESS);
    assert_eq!((std::fs::metadata(&path).unwrap().len(), mode_of(&path)), (32, 0o600));
    assert_eq!(pr::read_queue_key_file(&path).unwrap(), pr::load_queue_key(&b.home).unwrap());
    assert!(binary(&["proposals", "list", "--home", home, "--dir", pdir]).0);
    std::fs::remove_file(&path).unwrap();
    let (ok, _, err) = binary(&["proposals", "list", "--home", home, "--dir", pdir]);
    assert!(!ok && err.contains("no_queue_key: ") && err.contains("founds it"), "{}", err);
}

/// La clef lue sur un descripteur de fichier ouvert — refermé par la lecture seule, jamais deux fois · the key read on an
/// opened file descriptor — closed by the reading alone, never twice.
fn read_on_fd(home: &Path, path: &Path) -> pr::R<[u8; 32]> {
    let file = File::open(path).unwrap();
    let fd = file.as_raw_fd().to_string();
    let _keep = std::mem::ManuallyDrop::new(file);
    pr::load_queue_key_from(home, Some(&fd))
}

#[test]
fn the_server_receives_the_key_by_an_inherited_descriptor_never_by_a_path() {
    let b = Bench::new("queue-key-fd");
    // sans descripteur hérité (absent, ou une chaîne vide, fausse comme à la référence), la clef vient au coffre · with no
    // inherited descriptor (absent, or an empty string, false as the reference), the key comes from the vault
    assert_eq!(pr::load_queue_key_from(&b.home, None).unwrap(), b.key);
    assert_eq!(pr::load_queue_key_from(&b.home, Some("")).unwrap(), b.key);
    // un descripteur hérité : 32 octets lus sur lui, puis il se referme · an inherited descriptor: 32 bytes read from it, then it closes
    let other_key = b.root.join("other.key");
    std::fs::write(&other_key, [0x01u8; 32]).unwrap();
    assert_eq!(read_on_fd(&b.home, &other_key).unwrap(), [0x01u8; 32]);
    let vault_copy = b.root.join("vault-copy.key");
    std::fs::write(&vault_copy, b.key).unwrap();
    assert_eq!(read_on_fd(&b.home, &vault_copy).unwrap(), b.key);   // le même descripteur se relit : une ouverture neuve, un aléa nul · the same descriptor reads again: a new opening
    // un descripteur hérité sans clef au coffre : la clef vient de lui seul · an inherited descriptor with no key at the vault: the key comes from it alone
    let away = b.root.join("away.key");
    std::fs::rename(pr::queue_key_path(&b.home), &away).unwrap();
    assert_eq!(read_on_fd(&b.home, &vault_copy).unwrap(), b.key);
    std::fs::rename(&away, pr::queue_key_path(&b.home)).unwrap();
    // trente-trois octets : refusés, nommés · thirty-three bytes: refused, named
    let too_long = b.root.join("too-long.key");
    std::fs::write(&too_long, [0x02u8; 33]).unwrap();
    let file = File::open(&too_long).unwrap();
    let fd_text = file.as_raw_fd().to_string();
    let _keep = std::mem::ManuallyDrop::new(file);
    let e = pr::load_queue_key_from(&b.home, Some(&fd_text)).unwrap_err();
    assert_eq!((e.reason.clone(), e.detail.clone()), ("bad_queue_key".to_string(), format!("descriptor {} carries 33 bytes, not 32", fd_text)));
    // un dossier sur le descripteur : la lecture se refuse, nommée · a directory on the descriptor: the reading refuses, named
    let dir = File::open(&b.root).unwrap();
    let fd_text = dir.as_raw_fd().to_string();
    let _keep = std::mem::ManuallyDrop::new(dir);
    let e = pr::load_queue_key_from(&b.home, Some(&fd_text)).unwrap_err();
    assert_eq!(e.reason, "bad_queue_key");
    assert!(e.detail.starts_with(&format!("descriptor {}: ", fd_text)), "{}", e.sentence());
    // un numéro sous 3, un texte qui n'en est pas un · a number under 3, a text that is not one
    for text in ["2", "1", "0", "-4"] {
        let e = pr::load_queue_key_from(&b.home, Some(text)).unwrap_err();
        assert_eq!((e.reason.clone(), e.detail.clone()), ("bad_queue_key".to_string(), format!("{} must name a descriptor above 2", pr::QUEUE_KEY_FD_ENV)), "{}", text);
    }
    let e = pr::load_queue_key_from(&b.home, Some("not-a-number")).unwrap_err();
    assert_eq!((e.reason.clone(), e.detail.clone()), ("bad_queue_key".to_string(), format!("{} must be a descriptor number, not 'not-a-number'", pr::QUEUE_KEY_FD_ENV)));
    assert_eq!(pr::load_queue_key_from(&b.home, Some("3 3")).unwrap_err().detail, format!("{} must be a descriptor number, not '3 3'", pr::QUEUE_KEY_FD_ENV));
    assert_eq!(read_on_fd(&b.home, &vault_copy).map(|k| k == b.key), Ok(true));   // la variable lue une fois se dit : rien ne se referme de trop · the variable read once is unspoken: nothing closes twice
    // sur le vrai tuyau : le lanceur pose la clef sur `3`, le serveur la lit là, jamais au coffre — le coffre peut même manquer ·
    // over the real pipe: the launcher lays the key on `3`, the server reads it there, never at the vault — the vault may even be missing
    let agent = b.agent("fd");
    b.register(&agent);
    let key_file = b.root.join("launcher.key");
    std::fs::write(&key_file, b.key).unwrap();
    std::fs::rename(pr::queue_key_path(&b.home), &away).unwrap();
    let p = b.signed(&agent, 1, obj(&[("by", Value::Str("descriptor".into()))]));
    let (code, out, err) = over_pipe_with_fd(&b, &key_file, &[], &[propose_frame(&b, 1, &p)]);
    assert_eq!(code, 0, "{}", err);
    let response: Value = parse_json(out.lines().next().expect("une réponse · an answer")).unwrap();
    let content = response.get("result").and_then(|r| r.get("structuredContent")).expect("contenu · content");
    assert_eq!(content.get("ok"), Some(&Value::Bool(true)), "{}", out);
    assert!(!pr::queue_key_path(&b.home).exists());      // jamais au coffre : le serveur n'y touche pas · never at the vault: the server does not touch it
    let written = std::fs::read(b.pdir.join(pr::PENDING).join(format!("{}.json", pr::proposal_id(&p).unwrap()))).unwrap();
    assert_eq!(pr::open_queue(&b.key, &written).unwrap(), pr::canonical(&p).as_bytes());
    // une clef autre que celle du coffre, par le descripteur : le serveur scelle à elle, et le coffre n'ouvre pas · a key other
    // than the vault's, through the descriptor: the server seals at it, and the vault does not open
    let (code, out, err) = over_pipe_with_fd(&b, &other_key, &[], &[propose_frame(&b, 1, &b.signed(&agent, 2, obj(&[("by", Value::Str("descriptor".into()))])))]);
    assert_eq!(code, 0, "{}", err);
    let response: Value = parse_json(out.lines().next().unwrap()).unwrap();
    assert_eq!(response.get("result").and_then(|r| r.get("structuredContent")).and_then(|c| c.get("ok")), Some(&Value::Bool(true)), "{}", out);
    let sealed_elsewhere = std::fs::read(b.pdir.join(pr::PENDING).join(format!("{}.json", response.get("result").and_then(|r| r.get("structuredContent")).and_then(|c| c.get("id")).and_then(|v| v.as_str()).unwrap()))).unwrap();
    assert_eq!(pr::open_queue(&b.key, &sealed_elsewhere).unwrap_err().reason, "ciphertext_bad");
    assert!(pr::open_queue(&[0x01u8; 32], &sealed_elsewhere).is_ok());
    // sans le coffre ni descripteur valide : le lancement se refuse, nommé · without the vault nor a valid descriptor: the launch refuses, named
    let child = Command::new(env!("CARGO_BIN_EXE_triade-rs")).args(["serve-mcp", "--home"]).arg(&b.home).arg("--proposals").arg(&b.pdir).env(pr::QUEUE_KEY_FD_ENV, "not-a-number").stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let o = child.wait_with_output().unwrap();
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8(o.stderr).unwrap().contains(&format!("bad_queue_key: {} must be a descriptor number, not 'not-a-number'", pr::QUEUE_KEY_FD_ENV)));
    let child = Command::new(env!("CARGO_BIN_EXE_triade-rs")).args(["serve-mcp", "--home"]).arg(&b.home).arg("--proposals").arg(&b.pdir).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let o = child.wait_with_output().unwrap();
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8(o.stderr).unwrap().contains("no_queue_key: "));
    std::fs::rename(&away, pr::queue_key_path(&b.home)).unwrap();
    assert!(b.queue().intake(&b.signed(&agent, 3, obj(&[])), T0).is_ok());   // une clef venue d'ailleurs n'entrave pas la file du coffre · a key come from elsewhere hinders not the vault's queue
}

// ------------------------------------------------------------------------------------------ le scellement · the seal
#[test]
fn the_seal_opens_at_its_key_alone_and_refuses_an_altered_file() {
    let b = Bench::new("seal");
    b.register("a");
    let p = b.signed("a", 1, obj(&[("n", Value::Int(1))]));
    let plain = pr::canonical(&p).into_bytes();
    let blob = pr::seal_queue(&b.key, &plain).unwrap();
    assert_eq!(pr::open_queue(&b.key, &blob).unwrap(), plain);
    assert_eq!(blob.len(), pr::QUEUE_MAGIC.len() + pr::NONCE_BYTES + plain.len() + 16);
    assert_eq!(pr::QUEUE_MAGIC, b"TRIADE-Q1");
    assert_eq!(pr::QUEUE_MAGIC.len(), 9);
    // la forme, octet à octet : en-tête, aléa de 12 octets en clair, chiffre et étiquette à l'en-tête comme donnée associée · the
    // form, byte to byte: header, a 12-byte nonce in the clear, ciphertext and tag with the header as associated data
    assert_eq!(&blob[..9], pr::QUEUE_MAGIC);
    assert_eq!(triade_rs::primitives::chacha20poly1305_decrypt(&b.key, blob[9..21].try_into().unwrap(), &blob[21..], pr::QUEUE_MAGIC).unwrap(), plain);
    assert!(triade_rs::primitives::chacha20poly1305_decrypt(&b.key, blob[9..21].try_into().unwrap(), &blob[21..], b"").is_err());   // sans la donnée associée, rien · without the associated data, nothing
    // l'aléa change à chaque scellement · the nonce changes at every sealing
    assert_ne!(pr::seal_queue(&b.key, &plain).unwrap(), blob);
    assert_ne!(pr::seal_queue(&b.key, &plain).unwrap()[9..21], blob[9..21]);
    // une autre clef n'ouvre pas · another key does not open
    let other = [0x01u8; 32];
    assert_eq!(pr::open_queue(&other, &blob).unwrap_err().reason, "ciphertext_bad");
    // un fichier altéré, tronqué, allongé, à l'en-tête changé ou à l'aléa changé · an altered, truncated, lengthened file, with a changed header or nonce
    let mut wrong_header = blob.clone();
    wrong_header[8] = b'0';
    let mut zero_nonce = blob.clone();
    zero_nonce[9..21].fill(0);
    let mut flipped = blob.clone();
    let last = flipped.len() - 1;
    flipped[last] ^= 1;
    let mut flipped_head = blob.clone();
    flipped_head[21] ^= 1;
    let mut truncated_tag = blob[..blob.len() - 1].to_vec();
    truncated_tag.push(0);
    let mut extended = blob.clone();
    extended.push(0);
    let mut middle = blob.clone();
    middle[9 + 12 + 5] ^= 1;
    for bad in [Vec::new(), b"TRIADE-Q0".to_vec(), blob[..30].to_vec(), blob[..9].to_vec(), blob[..37].to_vec(), wrong_header.clone(), zero_nonce.clone(), flipped.clone(), flipped_head.clone(), extended, middle, truncated_tag] {
        let e = pr::open_queue(&b.key, &bad).unwrap_err();
        assert_eq!(e.reason, "ciphertext_bad", "{} octets · bytes", bad.len());
    }
    assert_eq!(pr::open_queue(&b.key, &blob[..36]).unwrap_err().detail, "not a sealed queue file (header TRIADE-Q1)");
    assert_eq!(pr::open_queue(&b.key, &blob[..37]).unwrap_err().detail, "the sealed queue file does not open at the queue key");   // la longueur minimale, sans le clair · the least length, without the clear
    assert_eq!(pr::open_queue(&b.key, &b"TRIADE-Q0".to_vec()).unwrap_err().detail, "not a sealed queue file (header TRIADE-Q1)");
    assert_eq!(pr::open_queue(&b.key, &zero_nonce).unwrap_err().detail, "the sealed queue file does not open at the queue key");
    assert_eq!(pr::open_queue(&b.key, &flipped).unwrap_err().detail, "the sealed queue file does not open at the queue key");
    // le clair ne s'ouvre pas non plus · the clear does not open either
    assert_eq!(pr::open_queue(&b.key, &plain).unwrap_err().reason, "ciphertext_bad");
    // un fichier de la file scellé par la file s'ouvre par la clef · a queue file sealed by the queue opens at the key
    assert!(b.queue().intake(&p, T0).is_ok());
    let written = std::fs::read(b.pdir.join(pr::PENDING).join(format!("{}.json", pr::proposal_id(&p).unwrap()))).unwrap();
    assert_eq!(pr::open_queue(&b.key, &written).unwrap(), plain);
}

// ------------------------------------------------------------------------------------------ le quota par lancement · the quota per launch
#[test]
fn the_session_quota_bounds_one_launch_and_a_relaunch_opens_a_new_one() {
    let b = Bench::new("session-quota");
    let agent = b.agent("q");
    b.register(&agent);
    assert_eq!(pr::SESSION_QUOTA, 200);
    let mut q = pr::Queue::new(&b.pdir, &b.key, 1).unwrap();
    assert_eq!((q.session_quota(), q.session_accepted, q.session_refused), (1, 0, 0));
    assert_eq!(q.intake(&b.signed(&agent, 1, obj(&[("n", Value::Int(1))])), T0).unwrap().get("ok"), Some(&Value::Bool(true)));
    let p2 = b.signed(&agent, 2, obj(&[("n", Value::Int(2))]));
    let e = q.intake(&p2, T0).unwrap_err();
    assert_eq!(e.reason, "quota_session");
    assert!(e.detail.starts_with("1 proposals accepted in this session, 1 allowed"), "{}", e.detail);
    assert_eq!((q.session_accepted, q.session_refused), (1, 1));
    assert_eq!(b.reasons().last(), Some(&"quota_session".to_string()));   // le refus se trace · the refusal is traced
    let last = b.calls().last().unwrap().clone();
    assert_eq!((last.get("accepted"), last.get("id"), last.get("reason")), (Some(&Value::Bool(false)), Some(&Value::Str(pr::proposal_id(&p2).unwrap())), Some(&Value::Str("quota_session".into()))));
    assert_eq!(b.pending().len(), 1);
    // chaque refus compte au bilan, hors quota compris ; le quota ne s'épuise pas par les refus · every refusal counts in the
    // balance, past the quota included; the quota is not spent by refusals
    assert_eq!(q.intake(&p2, T0).unwrap_err().reason, "quota_session");
    assert_eq!(q.intake(&Value::Null, T0).unwrap_err().reason, "bad_schema");
    let ghost = pr::sign(&b.seed, "ghost", 9, "act", obj(&[]), "system", None).unwrap();
    assert_eq!(q.intake(&ghost, T0).unwrap_err().reason, "unknown_agent");   // le quota se pose APRÈS le registre, la signature, les types et la taille, PAS avant : un agent inconnu reste « unknown_agent » · the quota is laid AFTER the registry, signature, types and size, NOT before: an unknown agent stays "unknown_agent"
    assert_eq!((q.session_accepted, q.session_refused), (1, 4));
    // un lancement neuf · a fresh launch
    let mut q2 = pr::Queue::new(&b.pdir, &b.key, 1).unwrap();
    assert_eq!(q2.intake(&p2, T0).unwrap().get("ok"), Some(&Value::Bool(true)));
    assert_eq!((q2.session_accepted, q2.session_refused), (1, 0));
    assert_eq!(b.pending().len(), 2);
    assert_eq!(pr::Queue::new(&b.pdir, &b.key, pr::SESSION_QUOTA).unwrap().session_quota(), pr::SESSION_QUOTA);
    assert_eq!((pr::SESSION_QUOTA_BOUND.0, pr::SESSION_QUOTA_BOUND.1), (1, pr::MAX_PENDING as i64));
    for bad in [0, -1, pr::MAX_PENDING as i64 + 1, i64::MAX] {
        let e = pr::Queue::new(&b.pdir, &b.key, bad).err().unwrap();
        assert_eq!((e.reason.as_str(), e.detail.as_str()), ("bad_session_quota", "a session quota is an integer in 1..1000"), "{}", bad);
    }
    assert_eq!(pr::Queue::new(&b.pdir, &b.key, pr::MAX_PENDING as i64).unwrap().session_quota(), pr::MAX_PENDING as i64);
    // le serveur tient le quota de son lancement : le second appel se refuse, nommé, à l'identique du Python · the server holds
    // its launch's quota: the second call refuses, named, identical to Python's
    let mut srv = Server::new(&b.home, "en", Some(&b.pdir), 1).unwrap();
    let (c, err) = call(&mut srv, "entry_propose", obj(&[("proposal", b.signed(&agent, 3, obj(&[("n", Value::Int(3))])))]));
    assert!(!err, "{:?}", c);
    assert_eq!(c.get("ok"), Some(&Value::Bool(true)));
    let p4 = b.signed(&agent, 4, obj(&[("n", Value::Int(4))]));
    let (c, err) = call(&mut srv, "entry_propose", obj(&[("proposal", p4.clone())]));
    assert_eq!((err, str_of(&c, "reason"), c.get("journal_written")), (true, "quota_session".to_string(), Some(&Value::Bool(false))));
    assert_eq!(str_of(&c, "error"), "quota_session: 1 proposals accepted in this session, 1 allowed: the holder relaunches the server");
    assert_eq!((c.get("agent").cloned(), c.get("seq").cloned(), c.get("nonce").cloned()), (p4.get("agent").cloned(), p4.get("seq").cloned(), p4.get("nonce").cloned()));   // le refus dit l'appel · the refusal tells the call
    assert_eq!(b.reasons().last(), Some(&"quota_session".to_string()));
    assert_eq!(b.pending().len(), 3);
    // le quota se refuse au lancement lui-même · the quota refuses at the launch itself
    assert_eq!(Server::new(&b.home, "en", Some(&b.pdir), 0).err().unwrap(), "bad_session_quota: a session quota is an integer in 1..1000");
    assert!(Server::new(&b.home, "en", Some(&b.pdir), pr::MAX_PENDING as i64 + 1).is_err());
    assert!(Server::new(&b.home, "en", None, 0).is_ok());   // sans dossier, le quota ne se juge pas · without a directory, the quota is not judged
    // par la ligne de commande du serveur · through the server's command line
    let (code, _, err) = over_pipe(&b, &["--session-quota", "1"], &[propose_frame(&b, 1, &b.signed(&agent, 5, obj(&[]))), propose_frame(&b, 2, &b.signed(&agent, 6, obj(&[])))]);
    assert_eq!(code, 0, "{}", err);
    let child = Command::new(env!("CARGO_BIN_EXE_triade-rs")).args(["serve-mcp", "--home"]).arg(&b.home).arg("--proposals").arg(&b.pdir).args(["--session-quota", "0"]).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let o = child.wait_with_output().unwrap();
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8(o.stderr).unwrap().contains("bad_session_quota: a session quota is an integer in 1..1000"));
    let child = Command::new(env!("CARGO_BIN_EXE_triade-rs")).args(["serve-mcp", "--home"]).arg(&b.home).arg("--proposals").arg(&b.pdir).args(["--session-quota", "x"]).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let o = child.wait_with_output().unwrap();
    assert_eq!(o.status.code(), Some(2));                  // un drapeau mal dit se refuse par la ligne · a badly said flag refuses at the line
}

#[test]
fn the_launch_balance_enters_the_call_log_at_exit() {
    let b = Bench::new("session-line");
    let agent = b.agent("s");
    b.register(&agent);
    let mut srv = Server::new(&b.home, "en", Some(&b.pdir), 50).unwrap();
    let (c, err) = call(&mut srv, "entry_propose", obj(&[("proposal", b.signed(&agent, 1, obj(&[])))]));
    assert!(!err, "{:?}", c);
    let (c, err) = call(&mut srv, "entry_propose", obj(&[("proposal", b.signed(&agent, 1, obj(&[])))]));
    assert!(err && str_of(&c, "reason") == "replay");
    assert_eq!(b.calls().len(), 2);                        // avant la fin, nul bilan · before the end, no balance
    srv.close();
    let lines: Vec<Value> = b.calls().into_iter().filter(|c| c.get("kind") == Some(&Value::Str("session".into()))).collect();
    assert_eq!(lines.len(), 1);
    let l = &lines[0];
    assert_eq!((l.get("accepted").and_then(|v| v.as_int()), l.get("refused").and_then(|v| v.as_int()), l.get("quota").and_then(|v| v.as_int())), (Some(1), Some(1), Some(50)));
    let ts = str_of(l, "ts");
    assert_eq!(ts.len(), 27);
    assert!(ts.ends_with('Z') && ts.as_bytes()[10] == b'T', "{}", ts);   // l'horodatage ISO des autres lignes · the other lines' ISO timestamp
    assert_eq!(canonical_of(l).matches('"').count(), 14);   // cinq champs, ni un de plus · five fields, not one more
    assert_eq!(b.calls().len(), 3);
    srv.close();
    assert_eq!(b.calls().iter().filter(|c| c.get("kind") == Some(&Value::Str("session".into()))).count(), 2);   // dit deux fois, il s'écrit deux fois · said twice, it is written twice
    assert_eq!(triade_rs::journal::head(&b.home).unwrap().0, 1);   // jamais au journal signé · never in the signed journal
    // un lancement sans appel dit son bilan nul · a launch without a call says its empty balance
    let idle = Server::new(&b.home, "en", Some(&b.pdir), pr::SESSION_QUOTA).unwrap();
    idle.close();
    let last = b.calls().last().unwrap().clone();
    assert_eq!((last.get("accepted"), last.get("refused"), last.get("quota")), (Some(&Value::Int(0)), Some(&Value::Int(0)), Some(&Value::Int(pr::SESSION_QUOTA))));
    // sur le vrai tuyau : la fin de l'entrée standard écrit le bilan, après les appels · over the real pipe: the end of the standard input writes the balance, after the calls
    std::fs::remove_file(b.pdir.join(pr::REFUSALS)).unwrap();
    let p = b.signed(&agent, 2, obj(&[]));
    let (code, out, err) = over_pipe(&b, &["--session-quota", "7"], &[propose_frame(&b, 1, &p), propose_frame(&b, 2, &p)]);
    assert_eq!(code, 0, "{}", err);
    assert_eq!(out.lines().count(), 2);
    let calls = b.calls();
    assert_eq!(calls.len(), 3);
    assert_eq!(calls[2].get("kind"), Some(&Value::Str("session".into())));
    assert_eq!((calls[2].get("accepted"), calls[2].get("refused"), calls[2].get("quota")), (Some(&Value::Int(1)), Some(&Value::Int(1)), Some(&Value::Int(7))));
    assert!(calls[0].get("kind").is_none() && calls[1].get("kind").is_none());
    // le recueil emporte le bilan au journal signé comme tout appel · the gathering carries the balance into the signed journal as any call
    let mut j = b.journal();
    let r = pr::collect(&mut j, &b.pdir, &b.key).unwrap();
    assert_eq!(r.get("calls").and_then(|v| v.as_int()), Some(3));
    j.unlock();
    assert!(b.calls().is_empty());
    // une voie fermée ne dit aucun bilan · a closed route says no balance
    Server::new(&b.home, "en", None, pr::SESSION_QUOTA).unwrap().close();
    assert!(b.calls().is_empty());
}

// ------------------------------------------------------------------------------------------ une file en clair de la première tranche · a clear queue of the first tranche
#[test]
fn a_clear_queue_of_the_first_tranche_is_sealed_in_place_at_register() {
    let b = Bench::new("clear-queue");
    let agent = b.agent("c");
    b.register(&agent);
    let p1 = b.signed(&agent, 1, obj(&[("n", Value::Int(1))]));
    let p2 = b.signed(&agent, 2, obj(&[("n", Value::Int(2))]));
    let p3 = b.signed(&agent, 3, obj(&[("n", Value::Int(3))]));
    let (i1, i2, i3) = (pr::proposal_id(&p1).unwrap(), pr::proposal_id(&p2).unwrap(), pr::proposal_id(&p3).unwrap());
    let d = b.pdir.join(pr::PENDING);
    for (pid, p) in [(&i1, &p1), (&i2, &p2)] {
        std::fs::write(d.join(format!("{}.json", pid)), pr::canonical(p)).unwrap();
    }
    std::fs::write(d.join("zz.json"), "not json at all").unwrap();
    let non_canonical = format!("{}\n", triade_rs::mcp::pretty_json(&p1));
    std::fs::write(d.join("nc.json"), &non_canonical).unwrap();   // une forme non canonique ne se rejoue pas · a non-canonical form is not replayed
    std::fs::write(d.join(format!("{}.json", i3)), triade_rs::mcp::pretty_json(&p3)).unwrap();   // non canonique sous un nom de proposition · non-canonical under a proposal's name
    std::fs::write(b.pdir.join(pr::DONE).join(format!("{}.json", i3)), pr::canonical(&p3)).unwrap();   // un jugé en clair · a judged one in the clear
    std::fs::write(b.pdir.join(pr::DONE).join("ff.json"), pr::canonical(&p3)).unwrap();              // un nom qui n'en est pas un · a name that is not one
    std::fs::write(d.join(format!("{}.countersign", i1)), "{}").unwrap();                            // la contresignature n'est pas une proposition · the countersignature is not a proposal
    std::fs::create_dir(d.join("abcdabcdabcdabcd.json")).unwrap();                                  // un dossier sous un nom de proposition · a directory under a proposal's name
    let home = b.home.to_str().unwrap();
    let pdir = b.pdir.to_str().unwrap();
    let r = pr::run_command("proposals", &args_of(&["register", "--home", home, "--dir", pdir, "--agent", "agent-clear", "--pubkey", &b.pub_hex])).unwrap();
    assert_eq!(r, ExitCode::SUCCESS);
    for (pid, p) in [(&i1, &p1), (&i2, &p2)] {
        let blob = std::fs::read(d.join(format!("{}.json", pid))).unwrap();
        assert_eq!(&blob[..9], pr::QUEUE_MAGIC, "{}", pid);
        assert_eq!(pr::open_queue(&b.key, &blob).unwrap(), pr::canonical(p).as_bytes());
        assert!(!d.join(format!("{}.json.tmp", pid)).exists());
    }
    let judged = std::fs::read(b.pdir.join(pr::DONE).join(format!("{}.json", i3))).unwrap();
    assert_eq!(pr::open_queue(&b.key, &judged).unwrap(), pr::canonical(&p3).as_bytes());   // les jugés en clair se scellent aussi · the judged ones in the clear are sealed too
    assert_eq!(std::fs::read_to_string(d.join("zz.json")).unwrap(), "not json at all");
    assert_eq!(std::fs::read_to_string(d.join("nc.json")).unwrap(), non_canonical);
    assert_eq!(std::fs::read_to_string(b.pdir.join(pr::DONE).join("ff.json")).unwrap(), pr::canonical(&p3));
    assert_eq!(std::fs::read_to_string(d.join(format!("{}.countersign", i1))).unwrap(), "{}");
    assert!(d.join("abcdabcdabcdabcd.json").is_dir());
    let mut j = b.journal();
    let acts: Vec<Value> = j.entries().unwrap().into_iter().filter(|e| str_of(e, "type") == pr::ACT_QUEUE_ENCRYPTED).collect();
    assert_eq!(acts.len(), 1);
    assert_eq!(acts[0].get("payload").and_then(|p| p.get("count")).and_then(|v| v.as_int()), Some(3));
    assert_eq!(str_of(&acts[0], "stream"), pr::STREAM);
    let registered: Vec<Value> = j.entries().unwrap().into_iter().filter(|e| str_of(e, "type") == pr::ACT_REGISTERED).collect();
    assert_eq!(registered.len(), 1);
    assert!(acts[0].get("seq").and_then(|v| v.as_int()) > registered[0].get("seq").and_then(|v| v.as_int()));   // l'inscription d'abord, le scellement ensuite · the registering first, the sealing next
    let listed = pr::list_pending(&b.pdir, &b.key).unwrap();
    let valid: Vec<String> = listed.iter().filter(|x| x.get("valid") == Some(&Value::Bool(true))).map(|x| str_of(x, "id")).collect();
    let mut expected_valid = vec![i1.clone(), i2.clone()];
    expected_valid.sort();
    assert_eq!(valid, expected_valid);                   // p3 en file, non canonique, ne se relit pas · p3 in the queue, non-canonical, is not re-read
    let unreadable: Vec<String> = listed.iter().filter(|x| x.get("valid") == Some(&Value::Bool(false))).map(|x| str_of(x, "file")).collect();
    let mut expected_unreadable = vec!["abcdabcdabcdabcd.json".to_string(), "nc.json".to_string(), "zz.json".to_string(), format!("{}.json", i3)];
    expected_unreadable.sort();
    assert_eq!(unreadable, expected_unreadable);   // les illisibles se disent, à leur nom · the unreadable are told, by name
    assert!(b.queue().intake(&b.signed(&agent, 4, obj(&[])), T0).is_ok());   // un nom étranger en file n'entrave pas l'entrée · a foreign name in the queue hinders no intake
    assert_eq!(pr::encrypt_clear_queue(&b.pdir, &b.key), Ok(0));   // déjà scellée · already sealed
    j.unlock();
    assert_eq!(pr::run_command("proposals", &args_of(&["register", "--home", home, "--dir", pdir, "--agent", "agent-clear", "--pubkey", &b.pub_hex, "--replace"])).unwrap(), ExitCode::SUCCESS);
    let mut j = b.journal();
    let acts: Vec<Value> = j.entries().unwrap().into_iter().filter(|e| str_of(e, "type") == pr::ACT_QUEUE_ENCRYPTED).collect();
    assert_eq!(acts.len(), 1);                            // rien à sceller : nul acte · nothing to seal: no act
    j.unlock();
    assert!(pr::read_proposal(&b.pdir, &i1, &b.key).is_ok());
}

// ------------------------------------------------------------------------------------------ la purge · the purge
#[test]
fn the_purge_erases_only_what_the_journal_judged() {
    let b = Bench::new("purge");
    let agent = b.agent("p");
    b.register(&agent);
    let (a, bb, c, u) = (b.signed(&agent, 1, obj(&[])), b.signed(&agent, 2, obj(&[])), b.signed(&agent, 3, obj(&[])), b.signed(&agent, 4, obj(&[])));
    let (ia, ib, ic, iu) = (pr::proposal_id(&a).unwrap(), pr::proposal_id(&bb).unwrap(), pr::proposal_id(&c).unwrap(), pr::proposal_id(&u).unwrap());
    let mut q = b.queue();
    for p in [&a, &bb, &c, &u] {
        assert!(q.intake(p, T0).is_ok());
    }
    let mut j = b.journal();
    pr::accept(&mut j, &b.pdir, &ia, &b.key).unwrap();
    pr::reject(&mut j, &b.pdir, &ib, "hors périmètre", &b.key).unwrap();
    std::fs::rename(b.pdir.join(pr::PENDING).join(format!("{}.json", iu)), b.pdir.join(pr::DONE).join(format!("{}.json", iu))).unwrap();   // jugé sans acte · judged with no act
    std::fs::write(b.pdir.join(pr::DONE).join("ff.json"), pr::canonical(&c)).unwrap();                                                    // en clair : illisible sous le scellement · in the clear: unreadable under the seal
    std::fs::write(b.pdir.join(pr::DONE).join(format!("{}.json", ic)), b.seal(&c)).unwrap();                                              // jugé sans acte, scellé · judged with no act, sealed
    std::fs::write(b.pdir.join(pr::DONE).join(format!("{}.countersign", ia)), "{}").unwrap();                                            // la contresignature suit sa proposition · the countersignature follows its proposal
    std::fs::write(b.pdir.join(pr::DONE).join("notes.txt"), "gardé · kept").unwrap();
    let sorted_done = |names: &[String]| {
        let mut v = names.to_vec();
        v.sort();
        v
    };
    let all = sorted_done(&[format!("{}.json", ia), format!("{}.json", ib), format!("{}.json", iu), format!("{}.json", ic), format!("{}.countersign", ia), "ff.json".to_string(), "notes.txt".to_string()]);
    assert_eq!(b.done(), all);
    // à sec : dit ce qui serait purgé, ne purge rien, n'écrit aucun acte · dry: tells what would be purged, purges nothing, writes no act
    let r = pr::purge(&mut j, &b.pdir, &b.key, None, true).unwrap();
    let n = |k: &str| r.get(k).and_then(|v| v.as_int()).unwrap_or(-1);
    assert_eq!((n("purged"), n("kept_unjudged"), n("undecryptable")), (2, 2, 1));   // deux jugés, deux non jugés (iu, ic), un illisible (ff.json) · two judged, two unjudged (iu, ic), one unreadable (ff.json)
    assert_eq!(r.get("dry_run"), Some(&Value::Bool(true)));
    assert!(r.get("act_seq").is_none(), "{}", canonical_of(&r));
    assert_eq!(r.get("ids"), Some(&Value::Arr(sorted_done(&[ia.clone(), ib.clone()]).into_iter().map(Value::Str).collect())));
    assert!(n("bytes") > 0);
    assert_eq!(b.done(), all);
    // trop récents pour l'âge demandé : tout reste, sans acte · too recent for the asked age: all stays, without an act
    let before = j.verify().unwrap().head_seq;
    let r = pr::purge(&mut j, &b.pdir, &b.key, Some(3600), false).unwrap();
    let n = |k: &str| r.get(k).and_then(|v| v.as_int()).unwrap_or(-1);
    assert_eq!((n("purged"), n("kept_unjudged"), n("undecryptable"), n("bytes")), (0, 4, 1, 0));
    assert!(r.get("act_seq").is_none());
    assert_eq!(b.done(), all);
    // sans âge : les deux jugés s'effacent, avec leur contresignature ; l'acte entre au journal · with no age: the two judged
    // ones vanish, with their countersignature; the act enters the journal
    let r = pr::purge(&mut j, &b.pdir, &b.key, Some(0), false).unwrap();
    let n = |k: &str| r.get(k).and_then(|v| v.as_int()).unwrap_or(-1);
    assert_eq!((n("purged"), n("kept_unjudged"), n("undecryptable"), n("bytes") > 0), (2, 2, 1, true));
    assert_eq!(r.get("ids"), Some(&Value::Arr(sorted_done(&[ia.clone(), ib.clone()]).into_iter().map(Value::Str).collect())));
    assert_eq!(r.get("act_seq").and_then(|v| v.as_int()), Some(before + 1));
    assert_eq!(b.done(), sorted_done(&[format!("{}.json", iu), format!("{}.json", ic), "ff.json".to_string(), "notes.txt".to_string()]));
    let entries = j.entries().unwrap();
    let acts: Vec<Value> = entries.iter().filter(|e| str_of(e, "type") == pr::ACT_PURGED).cloned().collect();
    assert_eq!(acts.len(), 1);
    let pl = acts[0].get("payload").unwrap();
    assert_eq!((pl.get("count").and_then(|v| v.as_int()), pl.get("ids"), pl.get("older_than")), (Some(2), Some(&Value::Arr(sorted_done(&[ia.clone(), ib.clone()]).into_iter().map(Value::Str).collect())), Some(&Value::Int(0))));
    assert_eq!(str_of(&acts[0], "stream"), pr::STREAM);
    assert!(j.verify().unwrap().ok);
    assert!(b.pdir.join(pr::PENDING).join(format!("{}.json", ic)).exists());   // la file n'est jamais purgée · the queue is never purged
    // un âge négatif se refuse, nommé · a negative age refuses, named
    let e = pr::purge(&mut j, &b.pdir, &b.key, Some(-1), false).unwrap_err();
    assert_eq!((e.reason.as_str(), e.detail.as_str()), ("bad_older_than", "--older-than is a number of seconds, 0 or more"));
    // rien de plus : aucun acte · nothing more: no act
    let r = pr::purge(&mut j, &b.pdir, &b.key, None, false).unwrap();
    assert_eq!(r.get("purged").and_then(|v| v.as_int()), Some(0));
    assert!(r.get("act_seq").is_none());
    assert_eq!(j.entries().unwrap().iter().filter(|e| str_of(e, "type") == pr::ACT_PURGED).count(), 1);
    // un acte ancien à l'horodatage ISO 8601 : l'âge le juge ; un acte à l'horodatage illisible vaut récent sous un âge, et se
    // purge sans âge · an old act with an ISO 8601 timestamp: the age judges it; an act with an unreadable timestamp reads as
    // recent under an age, and is purged without one
    let old_ts = "2020-01-01T00:00:00.000000Z";
    j.append(pr::ACT_REJECTED, obj(&[("id", Value::Str(iu.clone())), ("reason", Value::Str("ancien".into()))]), pr::STREAM, Some(old_ts.to_string())).unwrap();
    j.append(pr::ACT_COUNTERSIGNED, obj(&[("id", Value::Str(ic.clone()))]), pr::STREAM, Some("pas une date".into())).unwrap();
    assert_eq!(pr::purge(&mut j, &b.pdir, &b.key, Some(3600), false).unwrap().get("purged").and_then(|v| v.as_int()), Some(1));   // l'ancien seul · the old one alone
    assert!(b.pdir.join(pr::DONE).join(format!("{}.json", iu)).exists() == false);
    assert!(b.pdir.join(pr::DONE).join(format!("{}.json", ic)).exists());
    assert_eq!(pr::purge(&mut j, &b.pdir, &b.key, Some(0), false).unwrap().get("purged").and_then(|v| v.as_int()), Some(0));   // l'illisible vaut récent · the unreadable reads as recent
    assert_eq!(pr::purge(&mut j, &b.pdir, &b.key, None, false).unwrap().get("purged").and_then(|v| v.as_int()), Some(1));
    assert_eq!(b.done(), sorted_done(&["ff.json".to_string(), "notes.txt".to_string()]));
    // l'horodatage d'un acte d'il y a une heure, lu en secondes entières · the timestamp of an act an hour ago, read in whole seconds
    let stamped = b.signed(&agent, 10, obj(&[]));
    let istamped = pr::proposal_id(&stamped).unwrap();
    assert!(q.intake(&stamped, T0).is_ok());
    std::fs::rename(b.pdir.join(pr::PENDING).join(format!("{}.json", istamped)), b.pdir.join(pr::DONE).join(format!("{}.json", istamped))).unwrap();
    let now = triade_rs::write::now();
    j.append(pr::ACT_REJECTED, obj(&[("id", Value::Str(istamped.clone()))]), pr::STREAM, Some(now.clone())).unwrap();
    assert_eq!(pr::purge(&mut j, &b.pdir, &b.key, Some(3600), false).unwrap().get("purged").and_then(|v| v.as_int()), Some(0));
    assert_eq!(pr::purge(&mut j, &b.pdir, &b.key, Some(0), false).unwrap().get("purged").and_then(|v| v.as_int()), Some(1));
    assert!(j.verify().unwrap().ok);
    j.unlock();
}

// ------------------------------------------------------------------------------------------ le signataire distinct · the distinct signer
#[test]
fn a_distinct_signer_countersigns_before_any_acceptance() {
    let b = Bench::new("signer");
    let agent = b.agent("sg");
    b.register(&agent);
    let (sseed, spub) = new_key(&b, "signer.seed");
    let (other, opub) = new_key(&b, "other.seed");
    let home = b.home.to_str().unwrap();
    let pdir = b.pdir.to_str().unwrap();
    let p = b.signed(&agent, 1, obj(&[("n", Value::Int(1))]));
    let pid = pr::proposal_id(&p).unwrap();
    let cpath = |pid: &str| b.pdir.join(pr::PENDING).join(format!("{}{}", pid, pr::COUNTSIGN));
    assert!(b.queue().intake(&p, T0).is_ok());
    // sans signataire inscrit : la contresignature se refuse, nommée ; l'acceptation reste seule · with no registered signer:
    // the countersignature refuses, named; the acceptance stays alone
    assert_eq!(pr::countersign(&b.pdir, &b.key, &pid, &sseed).unwrap_err().reason, "no_signer");
    assert!(pr::signer_of(&pr::load_registry(&b.pdir).unwrap()).is_none());
    // la forme du signataire : un nom d'agent, 64 hex minuscules · the signer's shape: an agent's name, 64 lowercase hex
    assert_eq!(pr::register_signer(&b.pdir, "signeur", "zz").unwrap_err().reason, "bad_pubkey");
    assert_eq!(pr::register_signer(&b.pdir, "signeur", &spub.to_uppercase()).unwrap_err().reason, "bad_pubkey");
    for bad in ["bad name!", "", ".leading", &"x".repeat(65)] {
        assert_eq!(pr::register_signer(&b.pdir, bad, &spub).unwrap_err().reason, "bad_signer", "{}", bad);
    }
    assert!(pr::load_registry(&b.pdir).unwrap().get("signer").is_none());   // rien ne s'écrit d'un refus · nothing is written on a refusal
    // par la ligne de commande · through the command line
    let r = pr::run_command("proposals", &args_of(&["register-signer", "--home", home, "--dir", pdir, "signeur", "--pubkey", &spub])).unwrap();
    assert_eq!(r, ExitCode::SUCCESS);
    let signer = pr::load_registry(&b.pdir).unwrap().get("signer").cloned().unwrap();
    assert_eq!(pr::signer_of(&pr::load_registry(&b.pdir).unwrap()).unwrap(), signer);
    assert_eq!((str_of(&signer, "name"), str_of(&signer, "pubkey"), signer.get("revoked")), ("signeur".to_string(), spub.clone(), Some(&Value::Null)));
    assert!(str_of(&signer, "registered_at").ends_with('Z'));
    {
        let mut j = b.journal();
        let acts: Vec<Value> = j.entries().unwrap().into_iter().filter(|e| str_of(e, "type") == pr::ACT_SIGNER_REGISTERED).collect();
        assert_eq!(acts.len(), 1);
        assert_eq!(acts[0].get("payload"), Some(&obj(&[("name", Value::Str("signeur".into())), ("pubkey", Value::Str(spub.clone()))])));
        assert_eq!(str_of(&acts[0], "stream"), pr::STREAM);
        j.unlock();
    }
    // un autre nom sous un signataire inscrit : nommé ; le même nom se réinscrit · another name under a registered signer: named; the same name registers again
    let e = pr::register_signer(&b.pdir, "autre", &opub).unwrap_err();
    assert_eq!((e.reason.as_str(), e.detail.as_str()), ("signer_exists", "signeur is the registered signer — revoke it, or register again under its name"));
    assert_eq!(str_of(&pr::register_signer(&b.pdir, "signeur", &spub).unwrap(), "name"), "signeur");
    // l'acceptation exige la contresignature : absente, nommée · the acceptance requires the countersignature: absent, named
    let mut j = b.journal();
    let e = pr::accept(&mut j, &b.pdir, &pid, &b.key).unwrap_err();
    assert_eq!(e.reason, "countersigner_missing");
    assert_eq!(e.detail, format!("a signer is registered (signeur): {} awaits its countersignature — 'triade proposals countersign {} --key …'", pid, pid));
    assert_eq!(pr::read_countersign(&b.pdir, &pid, &pr::load_registry(&b.pdir).unwrap(), &agent, 1).unwrap_err().reason, "countersigner_missing");
    j.unlock();
    let listed: Vec<Value> = pr::list_pending(&b.pdir, &b.key).unwrap().into_iter().filter(|x| str_of(x, "id") == pid).collect();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].get("countersigned"), Some(&Value::Bool(false)));
    // une autre clé que celle du signataire inscrit · a key other than the registered signer's
    let e = pr::countersign(&b.pdir, &b.key, &pid, &other).unwrap_err();
    assert_eq!((e.reason.as_str(), e.detail.as_str()), ("bad_signer_key", "this key is not the registered key of signer signeur"));
    assert!(!cpath(&pid).exists());
    assert_eq!(pr::countersign(&b.pdir, &b.key, &"0".repeat(16), &sseed).unwrap_err().reason, "no_such_proposal");
    // une contresignature d'une autre clé, posée à la main, se refuse à l'acceptation · a countersignature of another key, laid by hand, is refused at acceptance
    let reg = pr::load_registry(&b.pdir).unwrap();
    let message = pr::countersign_message(&pid, &agent, 1);
    assert_eq!(message, format!("triade/countersign/v1|{}|{}|1", pid, agent).into_bytes());
    let cs = |seed: &[u8; 32], msg: &[u8]| Value::Str(hex::encode(triade_rs::primitives::ed25519_sign(seed, msg)));
    let hand = obj(&[("schema", Value::Str(pr::COUNTSIGN_SCHEMA.into())), ("id", Value::Str(pid.clone())), ("agent", Value::Str(agent.clone())), ("pseq", Value::Int(1)), ("sig", cs(&other, &message))]);
    std::fs::write(cpath(&pid), pr::canonical(&hand)).unwrap();
    let e = pr::read_countersign(&b.pdir, &pid, &reg, &agent, 1).unwrap_err();
    assert_eq!(e.reason, "countersigner_bad");
    assert_eq!(e.detail, "the countersignature does not verify at signer signeur's registered key, or binds another proposal");
    // un champ en trop, un schéma autre, une signature qui n'en est pas une · a field too many, another schema, a signature that is not one
    for bad in [plus(&hand, "extra", Value::Int(1)), with(&hand, "schema", Value::Str("triade/countersign/v2".into())), with(&hand, "sig", Value::Str("00".repeat(63))), with(&hand, "sig", Value::Int(1)), without(&hand, "pseq")] {
        std::fs::write(cpath(&pid), pr::canonical(&bad)).unwrap();
        let e = pr::read_countersign(&b.pdir, &pid, &reg, &agent, 1).unwrap_err();
        assert_eq!(e.reason, "countersigner_bad", "{}", canonical_of(&bad));
        assert!(e.detail.ends_with(&format!("does not hold a {} countersignature", pr::COUNTSIGN_SCHEMA)), "{}", e.sentence());
    }
    std::fs::write(cpath(&pid), b"{").unwrap();
    let e = pr::read_countersign(&b.pdir, &pid, &reg, &agent, 1).unwrap_err();
    assert_eq!(e.reason, "countersigner_bad");
    assert!(e.detail.starts_with(&format!("{} is not JSON: ", cpath(&pid).display())), "{}", e.sentence());
    std::fs::write(cpath(&pid), [0xff, 0xfe]).unwrap();
    assert_eq!(pr::read_countersign(&b.pdir, &pid, &reg, &agent, 1).unwrap_err().reason, "countersigner_bad");
    std::fs::write(cpath(&pid), pr::canonical(&hand)).unwrap();
    let mut j = b.journal();
    assert_eq!(pr::accept(&mut j, &b.pdir, &pid, &b.key).unwrap_err().reason, "countersigner_bad");
    assert_eq!(j.verify().unwrap().head_seq, 2);           // rien n'entra au journal d'une contresignature fausse · nothing entered the journal of a false countersignature
    j.unlock();
    std::fs::remove_file(cpath(&pid)).unwrap();
    // le signataire contresigne de SA clé, par la ligne de commande · the signer countersigns with ITS key, through the command line
    let r = pr::run_command("proposals", &args_of(&["countersign", "--home", home, "--dir", pdir, &pid, "--key", b.root.join("signer.seed").to_str().unwrap()])).unwrap();
    assert_eq!(r, ExitCode::SUCCESS);
    let raw = std::fs::read(cpath(&pid)).unwrap();
    assert_eq!(mode_of(&cpath(&pid)), 0o600);
    let line = parse_json(&String::from_utf8(raw.clone()).unwrap()).unwrap();
    assert_eq!(String::from_utf8(raw.clone()).unwrap(), pr::canonical(&line));   // la forme canonique, au byte · the canonical form, to the byte
    assert_eq!(line.get("schema"), Some(&Value::Str(pr::COUNTSIGN_SCHEMA.into())));
    assert_eq!((str_of(&line, "id"), str_of(&line, "agent"), line.get("pseq").cloned()), (pid.clone(), agent.clone(), Some(Value::Int(1))));
    assert_eq!(line.as_obj().map(|o| o.len()), Some(5));
    let mut sig = [0u8; 64];
    sig.copy_from_slice(&hex::decode(str_of(&line, "sig")).unwrap());
    let mut spub_bytes = [0u8; 32];
    spub_bytes.copy_from_slice(&hex::decode(&spub).unwrap());
    assert!(ed25519_verify(&spub_bytes, &message, &sig));   // la signature se vérifie à SA clé inscrite · the signature verifies at ITS registered key
    assert!(!ed25519_verify(&spub_bytes, &pr::countersign_message(&pid, &agent, 2), &sig));
    // déjà contresignée : nommé · already countersigned: named
    assert_eq!(pr::countersign(&b.pdir, &b.key, &pid, &sseed).unwrap_err().detail, format!("{} is already countersigned", pid));
    assert_eq!(pr::list_pending(&b.pdir, &b.key).unwrap().into_iter().find(|x| str_of(x, "id") == pid).unwrap().get("countersigned"), Some(&Value::Bool(true)));
    // la liste ne dit pas la contresignature comme un fichier de la file · the list does not tell the countersignature as a queue file
    assert_eq!(pr::list_pending(&b.pdir, &b.key).unwrap().len(), 1);
    assert_eq!(b.pending().len(), 2);                       // elle compte pourtant à la file · it yet counts in the queue
    // l'acceptation : l'acte porte le signataire et sa signature, le fichier suit vers les jugés · the acceptance: the act
    // carries the signer and its signature, the file follows to the judged ones
    let mut j = b.journal();
    let r = pr::accept(&mut j, &b.pdir, &pid, &b.key).unwrap();
    assert_eq!((str_of(&r, "status"), str_of(&r, "signer"), r.get("act_seq").and_then(|v| v.as_int())), ("accepted".to_string(), "signeur".to_string(), Some(4)));
    let entries = j.entries().unwrap();
    let act = entries.iter().find(|e| str_of(e, "type") == pr::ACT_COUNTERSIGNED).unwrap();
    let pl = act.get("payload").unwrap();
    assert_eq!((str_of(pl, "signer"), pl.get("csig")), ("signeur".to_string(), line.get("sig")));
    assert_eq!(pl.as_obj().map(|o| o.len()), Some(10));    // les huit champs de toujours, et deux de plus · the eight fields as ever, and two more
    assert!(b.pdir.join(pr::DONE).join(format!("{}{}", pid, pr::COUNTSIGN)).exists());
    assert!(!cpath(&pid).exists());
    assert!(!b.pdir.join(pr::PENDING).join(format!("{}.json", pid)).exists());
    // une contresignature qui lie une autre proposition se refuse · a countersignature binding another proposal is refused
    let p2 = b.signed(&agent, 2, obj(&[("n", Value::Int(2))]));
    let pid2 = pr::proposal_id(&p2).unwrap();
    assert!(b.queue().intake(&p2, T0).is_ok());
    let stale = obj(&[("schema", Value::Str(pr::COUNTSIGN_SCHEMA.into())), ("id", Value::Str(pid2.clone())), ("agent", Value::Str(agent.clone())), ("pseq", Value::Int(2)), ("sig", cs(&sseed, &message))]);
    std::fs::write(cpath(&pid2), pr::canonical(&stale)).unwrap();
    let e = pr::accept(&mut j, &b.pdir, &pid2, &b.key).unwrap_err();
    assert_eq!((e.reason.as_str(), e.detail.as_str()), ("countersigner_bad", "the countersignature does not verify at signer signeur's registered key, or binds another proposal"));
    let right = obj(&[("schema", Value::Str(pr::COUNTSIGN_SCHEMA.into())), ("id", Value::Str(pid2.clone())), ("agent", Value::Str(agent.clone())), ("pseq", Value::Int(2)), ("sig", cs(&sseed, &pr::countersign_message(&pid2, &agent, 2)))]);
    std::fs::write(cpath(&pid2), pr::canonical(&with(&right, "pseq", Value::Int(3)))).unwrap();   // le bon message sous un mauvais numéro · the right message under a wrong number
    assert_eq!(pr::accept(&mut j, &b.pdir, &pid2, &b.key).unwrap_err().reason, "countersigner_bad");
    std::fs::write(cpath(&pid2), pr::canonical(&right)).unwrap();
    j.unlock();
    // un refus déplace aussi la contresignature · a refusal moves the countersignature too
    let p3 = b.signed(&agent, 3, obj(&[("n", Value::Int(3))]));
    let pid3 = pr::proposal_id(&p3).unwrap();
    assert!(b.queue().intake(&p3, T0).is_ok());
    assert!(pr::countersign(&b.pdir, &b.key, &pid3, &sseed).is_ok());
    let mut j = b.journal();
    assert_eq!(str_of(&pr::reject(&mut j, &b.pdir, &pid3, "refusée", &b.key).unwrap(), "status"), "rejected");
    j.unlock();
    assert!(b.pdir.join(pr::DONE).join(format!("{}{}", pid3, pr::COUNTSIGN)).exists());
    assert!(!cpath(&pid3).exists());
    // un signataire révoqué rend le porteur seul · a revoked signer leaves the holder alone
    let r = pr::run_command("proposals", &args_of(&["revoke-signer", "--home", home, "--dir", pdir, "signeur", "--reason", "parti"])).unwrap();
    assert_eq!(r, ExitCode::SUCCESS);
    let revoked = pr::load_registry(&b.pdir).unwrap().get("signer").cloned().unwrap();
    assert_eq!((str_of(revoked.get("revoked").unwrap(), "reason"), revoked.get("name")), ("parti".to_string(), Some(&Value::Str("signeur".into()))));
    assert!(pr::signer_of(&pr::load_registry(&b.pdir).unwrap()).is_none());
    let mut j = b.journal();
    let acts: Vec<Value> = j.entries().unwrap().into_iter().filter(|e| str_of(e, "type") == pr::ACT_SIGNER_REVOKED).collect();
    assert_eq!(acts.len(), 1);
    assert_eq!(str_of(acts[0].get("payload").unwrap(), "name"), "signeur");
    assert_eq!(str_of(acts[0].get("payload").unwrap(), "reason"), "parti");
    assert_eq!(acts[0].get("payload").and_then(|p| p.get("at")), revoked.get("revoked").and_then(|r| r.get("at")));
    let r = pr::accept(&mut j, &b.pdir, &pid2, &b.key).unwrap();
    assert_eq!(str_of(&r, "status"), "accepted");
    assert!(r.get("signer").is_none());                    // seul le porteur contresigne · the holder alone countersigns
    let act = j.entries().unwrap().into_iter().filter(|e| str_of(e, "type") == pr::ACT_COUNTERSIGNED).last().unwrap();
    assert!(act.get("payload").and_then(|p| p.get("signer")).is_none() && act.get("payload").and_then(|p| p.get("csig")).is_none());
    assert!(act.get("payload").unwrap().as_obj().map(|o| o.len()) == Some(8));
    assert!(b.pdir.join(pr::DONE).join(format!("{}{}", pid2, pr::COUNTSIGN)).exists());   // le fichier présent suit quand même · the present file follows anyway
    j.unlock();
    assert_eq!(pr::list_pending(&b.pdir, &b.key).unwrap().iter().find(|x| str_of(x, "id") == pid3).is_none(), true);
    assert!(pr::list_pending(&b.pdir, &b.key).unwrap().iter().all(|x| x.get("countersigned") == Some(&Value::Null)));
    // révoqué : le nom ne se révoque plus, la clef ne contresigne plus · revoked: the name revokes no more, the key countersigns no more
    let e = pr::revoke_signer(&b.pdir, "signeur", "").unwrap_err();
    assert_eq!((e.reason.as_str(), e.detail.as_str()), ("unknown_signer", "signeur is not the registered signer"));
    assert_eq!(pr::revoke_signer(&b.pdir, "autre", "").unwrap_err().reason, "unknown_signer");
    let p4 = b.signed(&agent, 4, obj(&[]));
    assert!(b.queue().intake(&p4, T0).is_ok());
    assert_eq!(pr::countersign(&b.pdir, &b.key, &pr::proposal_id(&p4).unwrap(), &sseed).unwrap_err().reason, "no_signer");
    // un autre signataire s'inscrit sous son nom ; l'ancienne clef n'est plus la sienne · another signer registers under its
    // name; the former key is no longer its
    let s2 = pr::register_signer(&b.pdir, "autre", &opub).unwrap();
    assert_eq!(str_of(&s2, "name"), "autre");
    assert_eq!(pr::countersign(&b.pdir, &b.key, &pr::proposal_id(&p4).unwrap(), &sseed).unwrap_err().reason, "bad_signer_key");
    assert!(pr::countersign(&b.pdir, &b.key, &pr::proposal_id(&p4).unwrap(), &other).is_ok());
    assert_eq!(str_of(pr::revoke_signer(&b.pdir, "autre", "parti aussi").unwrap().get("revoked").unwrap(), "reason"), "parti aussi");
    assert_eq!(pr::revoke_signer(&b.pdir, "autre", "").unwrap_err().reason, "unknown_signer");   // dit deux fois · said twice
    assert!(triade_rs::journal::verify_home(&b.home).unwrap().ok);
}

// ------------------------------------------------------------------------------------------ les témoins d'équivocation · the equivocation witnesses
#[test]
fn two_witness_manifests_name_an_equivocation_a_third_party_reads() {
    let b = Bench::new("witness-a");
    let c = Bench::new("witness-b");
    for bench in [&b, &c] {
        let mut j = bench.journal();
        j.ensure_identity().unwrap();                     // la clef du journal naît : c'est elle qui signe le manifeste · the journal's key is born: it signs the manifest
        j.unlock();
    }
    let agent = b.agent("w");                               // même agent, même numéro, deux journaux · same agent, same number, two journals
    b.register(&agent);
    pr::register(&c.pdir, &agent, &b.pub_hex, None, None, pr::QUOTA_ENTRIES_PER_HOUR, pr::QUOTA_BYTES_PER_HOUR, pr::QUOTA_MAX_PAYLOAD, true).unwrap();
    let nonce = hex::encode(triade_rs::write::random_bytes(16).unwrap());
    let truth = pr::sign(&b.seed, &agent, 1, "act", obj(&[("n", Value::Int(1))]), "system", Some(nonce.clone())).unwrap();
    let lie = pr::sign(&b.seed, &agent, 1, "act", obj(&[("n", Value::Str("autre chose".into()))]), "system", Some(nonce)).unwrap();   // même agent, même séquence, autre contenu · same agent, same sequence, other content
    let (id_truth, id_lie) = (pr::proposal_id(&truth).unwrap(), pr::proposal_id(&lie).unwrap());
    assert_ne!(id_truth, id_lie);
    assert!(b.queue().intake(&truth, T0).is_ok());
    assert!(c.queue().intake(&lie, T0).is_ok());
    // sans contresignature au journal, le manifeste est vide et se signe quand même · with no countersignature at the journal, the manifest is empty and signs all the same
    let mut j0 = b.journal();
    let empty = pr::witness_manifest(&mut j0, None).unwrap();
    assert_eq!(empty.get("entries"), Some(&Value::Arr(vec![])));
    assert_eq!(empty.get("count").and_then(|v| v.as_int()), Some(0));
    assert_eq!(str_of(&empty, "digest"), sha256_hex(b"[]"));
    j0.unlock();
    let mut j = b.journal();
    pr::accept(&mut j, &b.pdir, &id_truth, &b.key).unwrap();
    let wa = pr::export_witnesses(&mut j, None).unwrap();
    let mut j2 = c.journal();
    pr::accept(&mut j2, &c.pdir, &id_lie, &c.key).unwrap();
    let out_b = c.root.join("b.json");
    let wb = pr::export_witnesses(&mut j2, Some(&out_b)).unwrap();
    assert_eq!(wb.get("count").and_then(|v| v.as_int()), Some(1));
    assert_eq!(wb.get("out").and_then(|v| v.as_str()), Some(out_b.to_str().unwrap()));
    assert_eq!(wb.get("manifest"), Some(&Value::Null));   // écrit au fichier, il ne se rend pas · written to the file, it is not returned
    assert_eq!(wb.get("act_seq").and_then(|v| v.as_int()), Some(4));
    let m = wa.get("manifest").cloned().unwrap();
    assert_eq!(wa.get("out"), Some(&Value::Null));
    assert_eq!(str_of(&m, "schema"), pr::WITNESS_SCHEMA);
    let entries = vec![obj(&[("agent", Value::Str(agent.clone())), ("pseq", Value::Int(1)), ("id", Value::Str(id_truth.clone())), ("sig", truth.get("sig").cloned().unwrap())])];
    assert_eq!(canonical_of(m.get("entries").unwrap()), canonical_of(&Value::Arr(entries.clone())));
    assert_eq!(m.get("count").and_then(|v| v.as_int()), Some(1));   // le compte dit les entrées · the count tells the entries
    assert_eq!((m.get("first_seq").and_then(|v| v.as_int()), m.get("last_seq").and_then(|v| v.as_int())), (Some(1), Some(3)));
    assert_eq!(str_of(&m, "pubkey"), hex::encode(j.public_key().unwrap().unwrap()));
    let digest = sha256_hex(triade_rs::json::canonical_json(&Value::Arr(entries.clone())).as_bytes());
    assert_eq!(str_of(&m, "digest"), digest);             // le condensat se recalcule · the digest recomputes
    let mut public = [0u8; 32];
    public.copy_from_slice(&hex::decode(str_of(&m, "pubkey")).unwrap());
    let mut sig = [0u8; 64];
    sig.copy_from_slice(&hex::decode(str_of(&m, "sig")).unwrap());
    assert_eq!(pr::witness_message(&digest), format!("{}|{}", pr::WITNESS_SCHEMA, digest).into_bytes());
    assert!(ed25519_verify(&public, &pr::witness_message(&digest), &sig));   // signé par la clef du journal · signed by the journal's key
    assert!(!ed25519_verify(&public, &pr::witness_message("00"), &sig));
    assert_eq!(m.as_obj().map(|o| o.len()), Some(8));
    // le fichier écrit : le JSON canonique, un saut de ligne · the written file: the canonical JSON, one newline
    let raw_b = std::fs::read(&out_b).unwrap();
    let m_b: Value = parse_json(&String::from_utf8(raw_b.clone()).unwrap()).unwrap();
    assert_eq!(raw_b, (triade_rs::json::canonical_json(&m_b) + "\n").into_bytes());
    assert_eq!(str_of(&m_b, "pubkey"), hex::encode(j2.public_key().unwrap().unwrap()));
    assert_ne!(str_of(&m_b, "digest"), digest);
    assert_ne!(str_of(&m_b, "sig"), str_of(&m, "sig"));
    // le tiers lit : une équivocation, les deux signatures à l'appui · the third party reads: one equivocation, both signatures in support
    let a_path = b.root.join("a.json");
    std::fs::write(&a_path, triade_rs::json::canonical_json(&m) + "\n").unwrap();
    let r = pr::check_witnesses(&a_path, &out_b, None, None).unwrap();
    assert_eq!(r.get("equivocal"), Some(&Value::Bool(true)));
    assert_eq!(r.get("shared").and_then(|v| v.as_int()), Some(1));
    assert_eq!(r.get("agents"), Some(&Value::Arr(vec![Value::Str(agent.clone())])));
    let equivocation = obj(&[
        ("agent", Value::Str(agent.clone())),
        ("pseq", Value::Int(1)),
        ("ids", Value::Arr(vec![Value::Str(id_truth.clone()), Value::Str(id_lie.clone())])),
        ("sigs", Value::Arr(vec![truth.get("sig").cloned().unwrap(), lie.get("sig").cloned().unwrap()])),
    ]);
    assert_eq!(canonical_of(r.get("equivocations").unwrap()), canonical_of(&Value::Arr(vec![equivocation])));
    assert_eq!(canonical_of(r.get("manifests").unwrap()), canonical_of(&Value::Arr(vec![
        obj(&[("path", Value::Str(a_path.to_str().unwrap().to_string())), ("pubkey", m.get("pubkey").cloned().unwrap()), ("count", Value::Int(1)), ("digest", m.get("digest").cloned().unwrap())]),
        obj(&[("path", Value::Str(out_b.to_str().unwrap().to_string())), ("pubkey", m_b.get("pubkey").cloned().unwrap()), ("count", Value::Int(1)), ("digest", m_b.get("digest").cloned().unwrap())]),
    ])));
    // le même manifeste deux fois : partagé, aucune équivocation · the same manifest twice: shared, no equivocation
    let r = pr::check_witnesses(&a_path, &a_path, None, None).unwrap();
    assert_eq!(r.get("equivocal"), Some(&Value::Bool(false)));
    assert_eq!(r.get("shared").and_then(|v| v.as_int()), m.get("count").and_then(|v| v.as_int()));
    assert_eq!(r.get("equivocations"), Some(&Value::Arr(vec![])));
    // par la ligne de commande : sortie 3 sur équivocation, sortie propre sinon · through the command line: exit 3 on an equivocation, a clean exit otherwise
    let (ok, out, err) = binary(&["proposals", "check-witnesses", &a_path.to_str().unwrap(), &out_b.to_str().unwrap()]);
    assert!(!ok);
    assert!(err.contains("ÉQUIVOCATION") && err.contains("EQUIVOCATION:"), "{}", err);
    let spoken: Value = parse_json(&out).unwrap();
    assert_eq!(spoken.get("equivocal"), Some(&Value::Bool(true)));
    assert_eq!(std::process::ExitCode::from(3), pr::run_command("proposals", &args_of(&["check-witnesses", a_path.to_str().unwrap(), out_b.to_str().unwrap()])).unwrap());
    assert_eq!(pr::run_command("proposals", &args_of(&["check-witnesses", a_path.to_str().unwrap(), a_path.to_str().unwrap()])).unwrap(), ExitCode::SUCCESS);
    let (ok, _, err) = binary(&["proposals", "check-witnesses", &a_path.to_str().unwrap(), &a_path.to_str().unwrap()]);
    assert!(ok && err.contains("aucune équivocation") && err.contains("no equivocation"), "{}", err);
    // un manifeste altéré, une clef inattendue : nommés · an altered manifest, an unexpected key: named
    let t_path = b.root.join("t.json");
    std::fs::write(&t_path, triade_rs::json::canonical_json(&with(&m, "entries", Value::Arr(vec![with(&entries[0], "id", Value::Str("0".repeat(16)))])))).unwrap();
    assert_eq!(pr::check_witnesses(&t_path, &a_path, None, None).unwrap_err().reason, "bad_witness_signature");
    std::fs::write(&t_path, triade_rs::json::canonical_json(&with(&m, "sig", Value::Str("0".repeat(128))))).unwrap();
    assert_eq!(pr::check_witnesses(&t_path, &a_path, None, None).unwrap_err().reason, "bad_witness_signature");
    std::fs::write(&t_path, triade_rs::json::canonical_json(&with(&m, "count", Value::Int(2)))).unwrap();
    assert_eq!(pr::check_witnesses(&t_path, &a_path, None, None).unwrap_err().reason, "bad_witness_signature");
    std::fs::write(&t_path, triade_rs::json::canonical_json(&with(&m, "digest", Value::Str("00".repeat(32))))).unwrap();
    let e = pr::check_witnesses(&t_path, &a_path, None, None).unwrap_err();
    assert_eq!((e.reason.clone(), e.detail.clone()), ("bad_witness_signature".to_string(), format!("{}: the manifest's digest or signature does not verify", t_path.display())));
    assert_eq!(pr::check_witnesses(&a_path, &a_path, Some("aa"), None).unwrap_err().reason, "unexpected_witness_key");   // une clef attendue qui n'est pas celle du manifeste · an expected key that is not the manifest's
    let e = pr::check_witnesses(&a_path, &a_path, Some(&"aa".repeat(32)), None).unwrap_err();
    assert_eq!((e.reason.clone(), e.detail.clone()), ("unexpected_witness_key".to_string(), format!("{} is signed by {}, not by the expected {}", a_path.display(), str_of(&m, "pubkey"), "aa".repeat(32))));
    assert_eq!(pr::check_witnesses(&a_path, &out_b, None, Some(&"BB".repeat(32))).unwrap_err().reason, "unexpected_witness_key");   // la clef attendue se dit en minuscules · the expected key is told lowercase
    assert_eq!(pr::check_witnesses(&a_path, &a_path, Some(str_of(&m, "pubkey").as_str()), Some(str_of(&m, "pubkey").as_str())).unwrap().get("equivocal"), Some(&Value::Bool(false)));
    assert_eq!(pr::check_witnesses(&b.root.join("absent.json"), &a_path, None, None).unwrap_err().reason, "bad_witnesses");
    std::fs::write(&t_path, b"{").unwrap();
    assert_eq!(pr::check_witnesses(&t_path, &a_path, None, None).unwrap_err().reason, "bad_witnesses");
    std::fs::write(&t_path, triade_rs::json::canonical_json(&without(&m, "sig"))).unwrap();
    let e = pr::check_witnesses(&t_path, &a_path, None, None).unwrap_err();
    assert_eq!((e.reason.clone(), e.detail.clone()), ("bad_witnesses".to_string(), format!("{} is not a {} manifest", t_path.display(), pr::WITNESS_SCHEMA)));
    std::fs::write(&t_path, triade_rs::json::canonical_json(&plus(&m, "extra", Value::Int(1)))).unwrap();
    assert_eq!(pr::check_witnesses(&t_path, &a_path, None, None).unwrap_err().reason, "bad_witnesses");
    std::fs::write(&t_path, triade_rs::json::canonical_json(&with(&m, "pubkey", Value::Str("zz".repeat(32))))).unwrap();
    assert_eq!(pr::check_witnesses(&t_path, &a_path, None, None).unwrap_err().reason, "bad_witnesses");
    std::fs::write(&t_path, triade_rs::json::canonical_json(&with(&m, "entries", Value::Arr(vec![plus(&entries[0], "extra", Value::Int(1))])))).unwrap();
    let e = pr::check_witnesses(&t_path, &a_path, None, None).unwrap_err();
    assert_eq!((e.reason.clone(), e.detail.clone()), ("bad_witnesses".to_string(), format!("{} holds a malformed entry", t_path.display())));
    std::fs::write(&t_path, triade_rs::json::canonical_json(&with(&m, "entries", Value::Arr(vec![with(&entries[0], "id", Value::Str("zz".repeat(8)))])))).unwrap();
    assert_eq!(pr::check_witnesses(&t_path, &a_path, None, None).unwrap_err().reason, "bad_witnesses");
    std::fs::write(&t_path, triade_rs::json::canonical_json(&with(&m, "entries", Value::Arr(vec![with(&entries[0], "pseq", Value::Str("1".into()))])))).unwrap();
    assert_eq!(pr::check_witnesses(&t_path, &a_path, None, None).unwrap_err().reason, "bad_witnesses");
    // un journal non signant : refusé, nommé · an unsigned journal: refused, named
    let unsigned = Bench::new("unsigned");               // un journal qui n'a jamais scellé n'a point de clef · a journal that never sealed holds no key
    let mut ju = unsigned.journal();
    assert!(ju.public_key().unwrap().is_none());
    assert_eq!(pr::witness_manifest(&mut ju, None).unwrap_err().reason, "unsigned_journal");
    assert_eq!(pr::export_witnesses(&mut ju, None).unwrap_err().detail, "the journal holds no signing key: a witnesses' manifest is signed by the journal's key");
    ju.unlock();
    // les actes du journal · the journal's acts
    let acts: Vec<Value> = j.entries().unwrap().into_iter().filter(|e| str_of(e, "type") == pr::ACT_WITNESSES).collect();
    assert_eq!(acts.len(), 1);
    assert_eq!(acts[0].get("payload"), Some(&obj(&[("count", Value::Int(1)), ("digest", Value::Str(digest.clone())), ("first_seq", Value::Int(1)), ("last_seq", Value::Int(3))])));   // la charge du journal, en forme canonique · the journal's payload, in canonical form
    assert_eq!(str_of(&acts[0], "stream"), pr::STREAM);
    assert!(j.verify().unwrap().ok);
    j.unlock();
    // par la ligne de commande : le manifeste s'exporte vers un fichier · through the command line: the manifest exports to a file
    let out_c = b.root.join("c.json");
    let home = b.home.to_str().unwrap();
    let pdir = b.pdir.to_str().unwrap();
    assert_eq!(pr::run_command("proposals", &args_of(&["witnesses", "--home", home, "--dir", pdir, "--out", out_c.to_str().unwrap()])).unwrap(), ExitCode::SUCCESS);
    let m_c: Value = parse_json(&std::fs::read_to_string(&out_c).unwrap()).unwrap();
    assert_eq!(canonical_of(m_c.get("entries").unwrap()), canonical_of(&Value::Arr(entries.clone())));
    assert_eq!(str_of(&m_c, "digest"), digest);
    let (_, out, err) = binary(&["proposals", "witnesses", "--home", home, "--dir", pdir]);
    let spoken: Value = parse_json(&out).unwrap();
    assert_eq!(canonical_of(spoken.get("manifest").and_then(|m| m.get("entries")).unwrap()), canonical_of(&Value::Arr(entries.clone())));
    assert!(err.contains("manifeste des témoins exporté") && err.contains("witnesses' manifest exported"), "{}", err);
    // le filtre `first_seq` : les actes sous le numéro donné ne se lisent pas · the `first_seq` filter: the acts under the given number are not read
    let mut j = b.journal();
    assert_eq!(pr::witness_manifest(&mut j, Some(4)).unwrap().get("count").and_then(|v| v.as_int()), Some(0));
    assert_eq!(pr::witness_manifest(&mut j, Some(3)).unwrap().get("count").and_then(|v| v.as_int()), Some(1));
    j.unlock();
}
#[test]
fn a_hand_that_misplaces_a_file_is_refused_or_counted_by_name() {
    let b = Bench::new("misplaced");
    {
        let mut j = b.journal();
        j.ensure_identity().unwrap();                     // la clef du journal naît : le manifeste des témoins se signe · the journal's key is born: the witnesses' manifest signs
        j.unlock();
    }
    let agent = b.agent("m");
    b.register(&agent);
    let (sseed, spub) = new_key(&b, "signer.seed");
    pr::register_signer(&b.pdir, "signeur", &spub).unwrap();
    let (p1, p2) = (b.signed(&agent, 1, obj(&[])), b.signed(&agent, 2, obj(&[])));
    let (id1, id2) = (pr::proposal_id(&p1).unwrap(), pr::proposal_id(&p2).unwrap());
    let mut q = b.queue();
    assert!(q.intake(&p1, T0).is_ok());
    assert!(q.intake(&p2, T0).is_ok());
    drop(q);
    // une contresignature déplacée sous le nom d'une autre proposition se refuse : elle lie l'identifiant, l'agent et la séquence · a
    // countersignature moved under another proposal's name is refused: it binds the identifier, the agent and the sequence
    pr::countersign(&b.pdir, &b.key, &id1, &sseed).unwrap();
    let cs1 = std::fs::read(b.pdir.join(pr::PENDING).join(format!("{}{}", id1, pr::COUNTSIGN))).unwrap();
    std::fs::write(b.pdir.join(pr::PENDING).join(format!("{}{}", id2, pr::COUNTSIGN)), &cs1).unwrap();
    let mut j = b.journal();
    assert_eq!(pr::accept(&mut j, &b.pdir, &id2, &b.key).unwrap_err().reason, "countersigner_bad");
    j.unlock();
    // un manifeste à neuf clefs, ou une entrée à cinq, se refuse · a manifest with nine keys, or an entry with five, is refused
    let mut j = b.journal();
    let m = pr::witness_manifest(&mut j, None).unwrap();
    j.unlock();
    let path = b.root.join("nine.json");
    let mut nine: Vec<(String, Value)> = m.as_obj().map(|o| o.to_vec()).unwrap_or_default();
    nine.push(("extra".into(), Value::Int(1)));
    std::fs::write(&path, triade_rs::json::canonical_json(&Value::Obj(nine))).unwrap();
    assert_eq!(pr::check_witnesses(&path, &path, None, None).unwrap_err().reason, "bad_witnesses");
    let mut five: Vec<(String, Value)> = m.as_obj().map(|o| o.to_vec()).unwrap_or_default();
    five.retain(|(k, _)| k != "entries");
    let mut entry = obj(&[("agent", Value::Str(agent.clone())), ("pseq", Value::Int(1)), ("id", Value::Str(id1.clone())), ("sig", Value::Str("00".repeat(64)))]);
    if let Value::Obj(o) = &mut entry {
        o.push(("extra".into(), Value::Int(1)));
    }
    five.push(("entries".into(), Value::Arr(vec![entry])));
    std::fs::write(&path, triade_rs::json::canonical_json(&Value::Obj(five))).unwrap();
    assert_eq!(pr::check_witnesses(&path, &path, None, None).unwrap_err().reason, "bad_witnesses");
    // un fichier scellé déplacé sous un autre nom au jugé : illisible, compté, gardé · a sealed file moved under another name in the
    // judged: unreadable, counted, kept
    std::fs::write(b.pdir.join(pr::DONE).join(format!("{}.json", id2)), b.seal(&p1)).unwrap();
    let mut j = b.journal();
    let r = pr::purge(&mut j, &b.pdir, &b.key, None, false).unwrap();
    j.unlock();
    let n = |k: &str| r.get(k).and_then(|v| v.as_int()).unwrap_or(-1);
    assert_eq!((n("purged"), n("undecryptable"), n("kept_unjudged")), (0, 1, 0));
    assert!(b.done().contains(&format!("{}.json", id2)));
    // un fichier en clair mal formé reste en clair au register : il n'est pas réparé · a malformed clear file stays clear at register: it is not repaired
    let c = Bench::new("clear-malformed");
    std::fs::create_dir_all(c.pdir.join(pr::PENDING)).unwrap();
    std::fs::create_dir_all(c.pdir.join(pr::DONE)).unwrap();
    std::fs::write(c.pdir.join(pr::PENDING).join("0123456789abcdef.json"), "{not json").unwrap();
    std::fs::write(c.pdir.join(pr::PENDING).join("aaaaaaaaaaaaaaaa.json"), "{}\n").unwrap();   // lisible, canonique, mal formé · readable, canonical, malformed
    // par la ligne de commande, seule à sceller la file claire au register · through the command line, alone in sealing the clear queue at register
    let r = pr::run_command("proposals", &args_of(&["register", "--home", c.home.to_str().unwrap(), "--dir", c.pdir.to_str().unwrap(), "--agent", &c.agent("cl"), "--pubkey", &c.pub_hex])).unwrap();
    assert_eq!(r, ExitCode::SUCCESS);
    assert_eq!(std::fs::read(c.pdir.join(pr::PENDING).join("0123456789abcdef.json")).unwrap(), b"{not json");
    assert_eq!(std::fs::read(c.pdir.join(pr::PENDING).join("aaaaaaaaaaaaaaaa.json")).unwrap(), b"{}\n");
    // une clef publique qui n'est pas 64 hex, ou une signature qui n'est pas 128 hex, se refuse nommée · a public key that is no 64 hex,
    // or a signature that is no 128 hex, is refused by name
    for (key, value) in [("pubkey", "zz"), ("sig", "zz")] {
        let mut bad: Vec<(String, Value)> = m.as_obj().map(|o| o.to_vec()).unwrap_or_default();
        bad.retain(|(k, _)| k != key);
        bad.push((key.into(), Value::Str(value.into())));
        std::fs::write(&path, triade_rs::json::canonical_json(&Value::Obj(bad))).unwrap();
        assert_eq!(pr::check_witnesses(&path, &path, None, None).unwrap_err().reason, "bad_witnesses", "{}", key);
    }
}

#[test]
fn the_witness_manifest_sorts_its_entries_by_agent_then_sequence() {
    let b = Bench::new("witness-sort");
    let mut j = b.journal();
    j.ensure_identity().unwrap();
    j.unlock();
    let a = b.agent("a");
    let w = b.agent("w");
    for agent in [&a, &w] {
        b.register(agent);
    }
    let accepted = |j: &mut Journal, agent: &str, pseq: i64| {
        let p = b.signed(agent, pseq, obj(&[("n", Value::Int(pseq))]));
        let id = pr::proposal_id(&p).unwrap();
        assert!(b.queue().intake(&p, T0).is_ok());
        pr::accept(j, &b.pdir, &id, &b.key).unwrap();
    };
    // l'ordre du journal : w|1, a|1, w|2 — le manifeste dit a|1, w|1, w|2 · the journal's order: w|1, a|1, w|2 — the manifest says a|1, w|1, w|2
    let mut j = b.journal();
    accepted(&mut j, &w, 1);
    accepted(&mut j, &a, 1);
    accepted(&mut j, &w, 2);
    j.unlock();
    let mut j = b.journal();
    let m = pr::witness_manifest(&mut j, None).unwrap();
    j.unlock();
    let keys_of = |m: &Value| -> Vec<String> {
        match m.get("entries") {
            Some(Value::Arr(a)) => a.iter().map(|x| format!("{}|{}", x.get("agent").and_then(|v| v.as_str()).unwrap_or(""), x.get("pseq").and_then(|v| v.as_int()).unwrap_or(0))).collect(),
            _ => vec![],
        }
    };
    assert_eq!(keys_of(&m), vec![format!("{}|1", a), format!("{}|1", w), format!("{}|2", w)]);
    assert_eq!(m.get("count").and_then(|v| v.as_int()), Some(3));
    // un filtrage dès la séquence de l'acte de w|2 (l'identité au journal occupe la séquence 1 : registres 2 et 3, actes 4, 5 et 6) ne garde que w|2 ·
    // a filter from the sequence of w|2's act (the journal's identity takes sequence 1: registers 2 and 3, acts 4, 5 and 6) keeps w|2 only
    let mut j = b.journal();
    let late = pr::witness_manifest(&mut j, Some(6)).unwrap();
    j.unlock();
    assert_eq!(keys_of(&late), vec![format!("{}|2", w)]);
}

// ------------------------------------------------------------------------------------------ les gestes de la tranche par la ligne de commande · the tranche's gestures through the command line
#[test]
fn the_holder_gestures_of_the_tranche_through_the_command_line() {
    let b = Bench::new("cli-tranche");
    {
        let mut j = b.journal();
        j.ensure_identity().unwrap();                     // la clef du journal naît : c'est elle qui signe le manifeste · the journal's key is born: it signs the manifest
        j.unlock();
    }
    let agent = b.agent("ct");
    let home = b.home.to_str().unwrap();
    let pdir = b.pdir.to_str().unwrap();
    let cli = |a: &[&str]| pr::run_command("proposals", &args_of(a));
    assert_eq!(cli(&["register", "--home", home, "--dir", pdir, "--agent", &agent, "--pubkey", &b.pub_hex]).unwrap(), ExitCode::SUCCESS);
    let mut q = b.queue();
    let p = b.signed(&agent, 1, obj(&[("via", Value::Str("cli".into()))]));
    let pid = pr::proposal_id(&p).unwrap();
    assert!(q.intake(&p, T0).is_ok());
    let json_of = |out: &str| -> Value { parse_json(out.trim()).unwrap() };
    let (ok, out, err) = binary(&["proposals", "accept", "--home", home, "--dir", pdir, &pid]);
    assert!(ok, "{}", err);
    assert_eq!(first_result(&out, "status").as_deref(), Some("accepted"));
    // à sec, puis pour de vrai, puis rien · dry, then for real, then nothing
    let (ok, out, err) = binary(&["proposals", "purge", "--home", home, "--dir", pdir, "--dry-run"]);
    assert!(ok, "{}", err);
    let r = json_of(&out);
    assert_eq!((r.get("purged").and_then(|v| v.as_int()), r.get("dry_run")), (Some(1), Some(&Value::Bool(true))));
    assert!(r.get("act_seq").is_none());
    assert!(b.pdir.join(pr::DONE).join(format!("{}.json", pid)).exists());
    assert!(err.contains("1 proposition(s) jugée(s) purgée(s)") && err.contains("1 judged proposal(s) purged"), "{}", err);
    let (ok, out, err) = binary(&["proposals", "purge", "--home", home, "--dir", pdir]);
    assert!(ok, "{}", err);
    let r = json_of(&out);
    assert_eq!(r.get("purged").and_then(|v| v.as_int()), Some(1));
    assert!(r.get("act_seq").is_some());
    assert!(r.get("bytes").and_then(|v| v.as_int()).unwrap() > 0);
    assert!(!b.pdir.join(pr::DONE).join(format!("{}.json", pid)).exists());
    let (ok, out, err) = binary(&["proposals", "purge", "--home", home, "--dir", pdir]);
    assert!(ok, "{}", err);
    assert_eq!(json_of(&out).get("purged").and_then(|v| v.as_int()), Some(0));
    assert!(err.contains("rien à purger") && err.contains("nothing to purge"), "{}", err);
    let (ok, out, err) = binary(&["proposals", "witnesses", "--home", home, "--dir", pdir]);
    assert!(ok, "{}", err);
    let r = json_of(&out);
    assert!(r.get("count").and_then(|v| v.as_int()).unwrap() >= 1);
    assert_eq!(r.get("manifest").and_then(|m| m.get("count")), r.get("count"));
    // un âge négatif se refuse · a negative age refuses
    let e = cli(&["purge", "--home", home, "--dir", pdir, "--older-than", "-1"]).unwrap_err();
    assert!(e.contains("bad_older_than"), "{}", e);
    let (ok, _, err) = binary(&["proposals", "purge", "--home", home, "--dir", pdir, "--older-than", "-1"]);
    assert!(!ok && err.contains("bad_older_than: --older-than is a number of seconds, 0 or more"), "{}", err);
    assert!(cli(&["purge", "--home", home, "--dir", pdir, "--older-than", "x"]).is_err());
    // les gestes du signataire · the signer's gestures
    let (_seed, spub) = new_key(&b, "s.seed");
    let (ok, out, err) = binary(&["proposals", "register-signer", "--home", home, "--dir", pdir, "signeur", "--pubkey", &spub]);
    assert!(ok, "{}", err);
    assert!(err.contains("signataire signeur inscrit") && err.contains("signer signeur registered"), "{}", err);
    let r = json_of(&out);
    assert_eq!((str_of(&r, "name"), str_of(&r, "pubkey")), ("signeur".to_string(), spub.clone()));
    let p2 = b.signed(&agent, 2, obj(&[]));
    let pid2 = pr::proposal_id(&p2).unwrap();
    assert!(q.intake(&p2, T0).is_ok());
    let (ok, _, err) = binary(&["proposals", "accept", "--home", home, "--dir", pdir, &pid2]);
    assert!(!ok && err.contains("countersigner_missing"), "{}", err);
    let (ok, out, err) = binary(&["proposals", "countersign", "--home", home, "--dir", pdir, &pid2, "--key", b.root.join("s.seed").to_str().unwrap()]);
    assert!(ok, "{}", err);
    assert!(err.contains("contresignée par le signataire") && err.contains("countersigned by the signer"), "{}", err);
    let r = json_of(&out);
    assert_eq!(str_of(&r, "id"), pid2);
    let (ok, out, err) = binary(&["proposals", "list", "--home", home, "--dir", pdir]);
    assert!(ok, "{}", err);
    let listed: Vec<Value> = json_of(&out).get("pending").and_then(|v| match v { Value::Arr(a) => Some(a.clone()), _ => None }).unwrap();
    assert_eq!(listed.iter().find(|x| str_of(x, "id") == pid2).unwrap().get("countersigned"), Some(&Value::Bool(true)));
    let (ok, out, err) = binary(&["proposals", "accept", "--home", home, "--dir", pdir, &pid2]);
    assert!(ok, "{}", err);
    assert_eq!(first_result(&out, "signer").as_deref(), Some("signeur"));
    let (ok, _, err) = binary(&["proposals", "revoke-signer", "--home", home, "--dir", pdir, "signeur", "--reason", "parti"]);
    assert!(ok, "{}", err);
    assert!(err.contains("signataire signeur révoqué") && err.contains("signer signeur revoked"), "{}", err);
    let (ok, _, err) = binary(&["proposals", "revoke-signer", "--home", home, "--dir", pdir, "signeur"]);
    assert!(!ok && err.contains("unknown_signer"), "{}", err);
    let (ok, _, err) = binary(&["proposals", "register-signer", "--home", home, "--dir", pdir, "autre", "--pubkey", "zz"]);
    assert!(!ok && err.contains("bad_pubkey"), "{}", err);
    let (ok, _, err) = binary(&["proposals", "countersign", "--home", home, "--dir", pdir, &pid2, "--key", b.root.join("s.seed").to_str().unwrap()]);
    assert!(!ok && err.contains("no_signer"), "{}", err);
    // des drapeaux et sous-gestes inconnus se nomment · unknown flags and sub-gestures are named
    assert!(cli(&["purge", "--home", home, "--dir", pdir, "--dry-run"]).is_ok());   // --dry-run ne prend aucune valeur · --dry-run takes no value
    assert_eq!(cli(&["purge", "--home", home, "--dir", pdir, "--older-than"]).unwrap_err(), "--older-than demande une valeur · --older-than needs a value");
    assert_eq!(cli(&["witnesses", "--home", home, "--dir", pdir, "-x"]).unwrap_err(), "argument inconnu · unknown argument -x");
    assert_eq!(cli(&["check-witnesses"]).unwrap_err(), "check-witnesses nomme deux manifestes · check-witnesses names two manifests");
    assert_eq!(cli(&["sign"]).unwrap_err(), "sous-commande inconnue · unknown subcommand sign");
    assert_eq!(cli(&["register-signer", "--home", home, "--dir", pdir, "--pubkey", &spub]).unwrap_err(), "NOM est exigé · NOM is required");
    assert_eq!(cli(&["countersign", "--home", home, "--dir", pdir, &pid2]).unwrap_err(), "--key est exigé · --key is required");
    // sans clef au coffre, les gestes autres que `register` et `check-witnesses` se refuse nommément · without a key at the
    // vault, the gestures other than `register` and `check-witnesses` refuse by name
    let away = b.root.join("away.key");
    std::fs::rename(pr::queue_key_path(&b.home), &away).unwrap();
    for gesture in [&["list", "--home", home, "--dir", pdir][..], &["purge", "--home", home, "--dir", pdir][..], &["witnesses", "--home", home, "--dir", pdir][..], &["register-signer", "--home", home, "--dir", pdir, "n", "--pubkey", &spub][..], &["collect", "--home", home, "--dir", pdir][..]] {
        let e = cli(gesture).unwrap_err();
        assert!(e.starts_with("no_queue_key: "), "{} → {}", gesture[0], e);
    }
    let a_path = b.root.join("a.json");
    std::fs::write(&a_path, "{}").unwrap();
    let e = pr::run_command("proposals", &args_of(&["check-witnesses", a_path.to_str().unwrap(), a_path.to_str().unwrap()])).unwrap_err();
    assert!(e.starts_with("bad_witnesses: ") && !e.contains("no_queue_key"), "{}", e);   // lu sans clef, refusé par la forme · read without the key, refused by the shape
    std::fs::rename(&away, pr::queue_key_path(&b.home)).unwrap();
}

trait ArrFirst {
    fn as_arr_first(&self) -> Option<Value>;
}

/// Le champ d'un objet dans le premier résultat d'une ligne de commande · a field of an object in a command line's first result.
fn first_result(out: &str, field: &str) -> Option<String> {
    let r = parse_json(out.trim()).unwrap();
    r.get("results").and_then(|r| r.as_arr_first()).and_then(|r| r.get(field).cloned()).and_then(|v| v.as_str().map(|v| v.to_string()))
}
impl ArrFirst for Value {
    fn as_arr_first(&self) -> Option<Value> {
        match self { Value::Arr(a) => a.first().cloned(), _ => None }
    }
}

// ------------------------------------------------------------------------------------------ la frontière du serveur · the server's boundary
#[test]
fn the_allowance_names_what_the_server_may_touch_and_nothing_else() {
    let b = Bench::new("allowance");
    let a = pr::allowance(&b.pdir);
    let p = |rel: &str| b.pdir.join(rel);
    // en lecture : le registre, l'état, le verrou, le journal des appels, les dossiers, les propositions — et les contresignatures
    // du signataire distinct · for reading: the registry, the state, the lock, the call log, the folders, the proposals — and the
    // distinct signer's countersignatures
    for rel in ["", ".", "pending", "done", "agents.json", "state.json", ".lock", "refusals.jsonl", "refusals.1.jsonl", "pending/0123456789abcdef.json", "done/0123456789abcdef.json", "pending/0123456789abcdef.countersign"] {
        assert!(a.allows(&p(rel), false, "open"), "{}", rel);
        assert!(a.allows(&p(rel), false, "remove"), "{}", rel);   // l'opération ne change rien à la lecture · the operation changes nothing to reading
    }
    for rel in ["state.json.tmp", "x.json", "pending/zz.json", "pending/0123456789abcde.json", "pending/0123456789abcdef.json.tmp", "pending/0123456789abcdef.countersign.json", "done/0123456789abcdef.countersign", "pending/.countersign", "pending/0123456789ABCDEF.json", "agents.tmp", "journal/seg-00000001.jl"] {
        assert!(!a.allows(&p(rel), false, "open"), "{}", rel);
    }
    // en écriture : l'état temporaire, le verrou, le journal des appels, la file — rien d'autre · for writing: the temporary
    // state, the lock, the call log, the queue — nothing else
    for rel in ["state.json.tmp", ".lock", "refusals.jsonl", "pending/0123456789abcdef.json"] {
        assert!(a.allows(&p(rel), true, "open"), "{}", rel);
    }
    for (rel, op) in [("agents.json", "open"), ("done/x", "open"), ("state.json", "open"), ("x.json", "open"), ("pending/../agents.json", "open"), ("pending/not-an-id.json", "open"), ("refusals.1.jsonl", "open"), ("pending/0123456789abcdef.countersign", "open"), ("state.json.tmp", "replace"), ("pending/0123456789abcdef.json", "replace"), ("pending/0123456789abcdef.json", "rename"), ("agents.json", "remove"), ("pending/x.json", "remove"), ("state.json", "remove"), ("pending/0123456789abcdef.json", "remove"), ("done/0123456789abcdef.json", "remove")] {
        assert!(!a.allows(&p(rel), true, op), "{} {}", rel, op);
    }
    assert!(a.allows(&p("state.json.tmp"), true, "remove"));   // le reliquat seul se retire · the leftover alone is removed
    // hors du dossier : rien, ni en lecture ni en écriture · outside the directory: nothing, neither for reading nor for writing
    assert!(!a.allows(&b.home.join("keys").join("identity.seed"), false, "open"));
    assert!(!a.allows(&b.home.join("journal").join("seg-00000001.jl"), false, "open"));
    assert!(!a.allows(&b.root.join("elsewhere"), true, "open"));
    assert!(!a.allows(&b.root.join("elsewhere"), false, "open"));
    assert!(!a.allows(&Path::new("/tmp/anywhere"), true, "open"));
    // un dossier homonyme par préfixe n'est pas le dossier · a directory sharing the prefix is not the directory
    let twin = PathBuf::from(format!("{}-twin", b.pdir.display()));
    assert!(!a.allows(&twin.join("agents.json"), false, "open"));
    assert!(!a.allows(&twin.join("pending").join("0123456789abcdef.json"), true, "open"));
    // un chemin relatif, un chemin à `..` : ramenés au dossier, comme la référence · a relative path, a path with `..`: brought
    // back to the directory, as the reference
    assert!(a.allows(&p("pending/../agents.json"), false, "open"));
    assert!(a.allows(&p("pending/./0123456789abcdef.json"), true, "open"));
    assert!(!a.allows(&p("pending/../../elsewhere.json"), true, "open"));
    // le renommage se juge à ses deux bouts : deux paires seules · a rename is judged at both its ends: two pairs alone
    assert!(a.rename(&p("state.json.tmp"), &p("state.json")));
    assert!(a.rename(&p("refusals.jsonl"), &p("refusals.1.jsonl")));
    for (src, dst) in [("state.json.tmp", "agents.json"), ("state.json", "state.json"), ("agents.json", "agents.old"), ("refusals.jsonl", "refusals.2.jsonl"), ("state.json.tmp", "../journal/FORMAT"), ("refusals.1.jsonl", "refusals.jsonl"), ("pending/0123456789abcdef.json", "done/0123456789abcdef.json")] {
        assert!(!a.rename(&p(src), &p(dst)), "{} → {}", src, dst);
    }
    assert!(!a.rename(&p("state.json.tmp"), &b.home.join("journal").join("FORMAT")));
    // la file tient sa frontière : les chemins qu'elle touche sous le serveur passent l'allowance · the queue holds its boundary:
    // the paths it touches under the server pass the allowance
    let agent = b.agent("al");
    b.register(&agent);
    let mut q = b.queue();
    assert!(q.intake(&b.signed(&agent, 1, obj(&[])), T0).is_ok());
    assert!(b.state().get("agents").and_then(|x| x.get(&agent)).is_some());
    let mut srv = b.server();
    assert!(call(&mut srv, "entry_propose", obj(&[("proposal", b.signed(&agent, 2, obj(&[])))])).1 == false);
    srv.close();
    assert_eq!(b.calls().last().unwrap().get("kind"), Some(&Value::Str("session".into())));
}
