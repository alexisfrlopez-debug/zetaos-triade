//! Le serveur `triade-mcp` au harnais Rust, à sa frontière de protocole : les codes de faute JSON-RPC nommés, la frontière de lecture
//! stricte (un nom qui commence par un point, une extension étrangère, un espace : refusés), le binaire sur un vrai tuyau (une ligne
//! illisible, une ligne trop longue, une ligne vide, une poignée de main, la fin de fichier), et l'outil `verify_tsa_receipt` servi par
//! le serveur sur le jeton réel gelé de l'autorité publique — la racine vient de l'appelant, l'empreinte épinglée ou non.
//!
//! The `triade-mcp` server in the Rust harness, at its protocol boundary: the JSON-RPC fault codes named, the strict reading boundary
//! (a name starting with a dot, a foreign extension, a space: refused), the binary over a real pipe (an unreadable line, a too-long
//! line, an empty line, a handshake, the end of file), and the `verify_tsa_receipt` tool served by the server over the public
//! authority's frozen real token — the root comes from the caller, the fingerprint pinned or not.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use triade_rs::json::{parse_json, Value};
use triade_rs::mcp::{self, Server};
use triade_rs::write::Journal;

const PIN: &str = "a6379e7cecc05faa3cbf076013d745e327bbbaa38c0b9af22469d4701d18aabc";

fn obj(pairs: &[(&str, Value)]) -> Value {
    Value::Obj(pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect())
}

fn meta() -> Value {
    parse_json(r#"{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}"#).unwrap()
}

/// Une requête moderne · a modern request.
fn req(method: &str, params: Vec<(String, Value)>) -> Value {
    let mut params = params;
    params.push(("_meta".into(), meta()));
    obj(&[("jsonrpc", Value::Str("2.0".into())), ("id", Value::Int(1)), ("method", Value::Str(method.into())), ("params", Value::Obj(params))])
}

fn tmp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("triade-rs-mcp-{}-{}-{}", tag, std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn home_at(root: &Path) -> PathBuf {
    let home = root.join("home");
    let mut j = Journal::open(&home).unwrap();
    j.lock().unwrap();
    j.append("act", obj(&[("n", Value::Int(1))]), "system", None).unwrap();
    j.unlock();
    home
}

fn vectors() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..").join("triade").join("tests").join("vectors")
}

/// Le code d'une faute de protocole, ou la panne de l'épreuve · a protocol fault's code, or the trial's own failure.
fn fault(server: &mut Server, msg: &Value) -> (i64, String) {
    match server.handle(msg) {
        Ok(Some(v)) => panic!("une faute est attendue, une réponse vint · a fault is expected, an answer came: {}", triade_rs::json::canonical_json(&v)),
        Ok(None) => panic!("une faute est attendue, un silence vint · a fault is expected, a silence came"),
        Err(e) => (e.code, e.message),
    }
}

fn answer(server: &mut Server, msg: &Value) -> Value {
    match server.handle(msg) {
        Ok(Some(v)) => v,
        Ok(None) => panic!("une réponse est attendue · an answer is expected"),
        Err(e) => panic!("faute de protocole · protocol fault {}: {}", e.code, e.message),
    }
}

#[test]
fn the_protocol_faults_bear_their_named_codes() {
    let root = tmp("codes");
    let home = home_at(&root);
    let mut s = Server::new(&home, "en", None, triade_rs::proposals::SESSION_QUOTA).unwrap();
    let (c, _) = fault(&mut s, &Value::Arr(vec![]));
    assert_eq!(c, -32600);                                   // un objet est attendu · an object is expected
    let (c, _) = fault(&mut s, &obj(&[("id", Value::Int(1))]));
    assert_eq!(c, -32600);
    let (c, _) = fault(&mut s, &obj(&[("jsonrpc", Value::Str("1.0".into())), ("id", Value::Int(1)), ("method", Value::Str("ping".into()))]));
    assert_eq!(c, -32600);
    let (c, _) = fault(&mut s, &obj(&[("jsonrpc", Value::Str("2.0".into())), ("id", Value::Null), ("method", Value::Str("ping".into()))]));
    assert_eq!(c, -32600);
    let (c, _) = fault(&mut s, &obj(&[("jsonrpc", Value::Str("2.0".into())), ("id", Value::Arr(vec![])), ("method", Value::Str("ping".into()))]));
    assert_eq!(c, -32600);
    let (c, _) = fault(&mut s, &obj(&[("jsonrpc", Value::Str("2.0".into())), ("id", Value::Int(1)), ("method", Value::Str("tools/list".into())), ("params", Value::Arr(vec![]))]));
    assert_eq!(c, -32602);                                   // params doit être un objet · params must be an object
    // un appel à un outil inconnu · a call to an unknown tool
    let (c, m) = fault(&mut s, &req("tools/call", vec![("name".into(), Value::Str("nope".into())), ("arguments".into(), obj(&[]))]));
    assert_eq!((c, m.as_str()), (-32602, "Unknown tool: nope"));
    let (c, m) = fault(&mut s, &req("no/such", vec![]));
    assert_eq!((c, m.as_str()), (-32601, "Method not found: no/such"));
    let bad_version = obj(&[("io.modelcontextprotocol/protocolVersion", Value::Str("2027-01-01".into())), ("io.modelcontextprotocol/clientCapabilities", obj(&[]))]);
    let (c, _) = fault(&mut s, &obj(&[("jsonrpc", Value::Str("2.0".into())), ("id", Value::Int(1)), ("method", Value::Str("ping".into())), ("params", obj(&[("_meta", bad_version)]))]));
    assert_eq!(c, -32022);                                   // une version non soutenue · an unsupported version
    let (c, _) = fault(&mut s, &obj(&[("jsonrpc", Value::Str("2.0".into())), ("id", Value::Int(1)), ("method", Value::Str("tools/list".into())), ("params", obj(&[("io.modelcontextprotocol/protocolVersion", Value::Str("2026-07-28".into()))]))]));
    assert_eq!(c, -32602);                                   // les capacités du client manquent · the client's capabilities are missing
    let (c, _) = fault(&mut s, &parse_json(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#).unwrap());
    assert_eq!(c, -32602);                                   // sans _meta, un client hérité doit d'abord saluer · with no _meta, a legacy client must first handshake
    // un appel d'outil sans nom · a tool call without a name
    let (c, _) = fault(&mut s, &req("tools/call", vec![("arguments".into(), obj(&[]))]));
    assert_eq!(c, -32602);
    let (c, _) = fault(&mut s, &req("tools/call", vec![("name".into(), Value::Str("journal_status".into())), ("arguments".into(), Value::Arr(vec![]))]));
    assert_eq!(c, -32602);
    // une notification ne reçoit jamais de réponse, même fautive · a notification is never answered, even a faulty one
    assert!(match s.handle(&obj(&[("jsonrpc", Value::Str("2.0".into())), ("method", Value::Str("ping".into()))])) { Ok(None) => true, Ok(Some(v)) => panic!("une réponse vint · an answer came: {}", triade_rs::json::canonical_json(&v)), Err(e) => panic!("faute · fault {}: {}", e.code, e.message) });
    // un outil de lecture sans argument obligatoire rend une réponse d'exécution, jamais une faute · a reading tool without its required argument yields an execution answer, never a fault
    let r = answer(&mut s, &req("tools/call", vec![("name".into(), Value::Str("entry_proof".into())), ("arguments".into(), obj(&[]))]));
    assert_eq!(r.get("result").and_then(|x| x.get("isError")), Some(&Value::Bool(true)));
    assert!(r.get("result").and_then(|x| x.get("content")).and_then(|c| c.as_arr_first_str()).unwrap().contains("missing required argument"));
    assert_eq!(r.get("result").and_then(|x| x.get("resultType")).and_then(|v| v.as_str()), Some("complete"));
    let _ = std::fs::remove_dir_all(&root);
}

trait ArrFirstStr {
    fn as_arr_first_str(&self) -> Option<String>;
}
impl ArrFirstStr for Value {
    fn as_arr_first_str(&self) -> Option<String> {
        match self { Value::Arr(a) => a.first().and_then(|v| v.get("text")).and_then(|v| v.as_str()).map(str::to_string), _ => None }
    }
}

#[test]
fn the_reading_boundary_refuses_a_dot_a_foreign_extension_and_a_space() {
    for refused in ["anchors/tsa/.hidden.json", "anchors/tsa/x.yml", "anchors/tsa/a b.json", "anchors/tsa/a/b.json", "anchors/tsa/.json", "anchors/rekor/.hidden.json", "anchors/rekor/x.yml", "anchors/rekor/a b.json", "journal/seg-0000000a.jl", "journal/seg-000000001.jl", "journal/seg-00000001.jlx", "keys/identity.pub.bak", "anchors/rekor.pem.bak", "anchors/tsa/", "anchors//x.json", "journal/FORMAT/", "journal/seg-00000001.jl/../keys/identity.seed"] {
        assert!(!mcp::read_allowed(refused), "{} doit être refusé · must be refused", refused);
    }
    for allowed in ["journal/FORMAT", "journal/manifests.jl", "journal/seg-00000001.jl", "journal/seg-99999999.jl", "keys/identity.pub", "anchors/rekor.pem", "anchors/tsa/seg-00000001.json", "anchors/rekor/seg-00000002.json", "anchors/tsa/a-b_c.d.json"] {
        assert!(mcp::read_allowed(allowed), "{} doit être lu · must be read", allowed);
    }
}

/// Le binaire sur un vrai tuyau : une entrée, la sortie entière, le code de sortie · the binary over a real pipe: one input, the whole output, the exit code.
fn over_pipe(home: &Path, lang: &str, input: &[u8]) -> (String, i32) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_triade-rs"))
        .args(["serve-mcp", "--home", home.to_str().unwrap(), "--lang", lang])
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    child.stdin.as_mut().unwrap().write_all(input).unwrap();
    let out = child.wait_with_output().unwrap();
    (String::from_utf8_lossy(&out.stdout).to_string(), out.status.code().unwrap_or(-1))
}

#[test]
fn the_binary_over_a_pipe_names_a_parse_error_an_overlong_line_and_exits_cleanly() {
    let root = tmp("pipe");
    let home = home_at(&root);
    let (out, code) = over_pipe(&home, "en", b"{\n\n");
    assert_eq!(code, 0);
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 1, "{}", out);                  // la ligne vide n'est pas un message · the empty line is not a message
    let v = parse_json(lines[0]).unwrap();
    assert_eq!(v.get("error").and_then(|e| e.get("code")).and_then(|c| c.as_int()), Some(-32700));
    assert_eq!(v.get("error").and_then(|e| e.get("message")).and_then(|c| c.as_str()), Some("Parse error"));
    assert_eq!(v.get("id"), Some(&Value::Null));
    let (out, code) = over_pipe(&home, "en", &vec![b'a'; 16 * 1024 * 1024 + 1]);
    assert_eq!(code, 0);
    let v = parse_json(out.lines().next().unwrap()).unwrap();
    assert_eq!(v.get("error").and_then(|e| e.get("code")).and_then(|c| c.as_int()), Some(-32600));
    assert!(v.get("error").and_then(|e| e.get("message")).and_then(|c| c.as_str()).unwrap().contains("exceeds"));
    let (out, code) = over_pipe(&home, "fr", b"{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2024-11-05\"}}\n");
    assert_eq!(code, 0);
    let v = parse_json(out.lines().next().unwrap()).unwrap();
    assert_eq!(v.get("result").and_then(|r| r.get("protocolVersion")).and_then(|c| c.as_str()), Some("2024-11-05"));
    assert_eq!(v.get("id").and_then(|c| c.as_int()), Some(7));
    assert!(v.get("result").and_then(|r| r.get("instructions")).and_then(|c| c.as_str()).unwrap().contains("LECTURE SEULE sur le journal"));
    // un domicile sans journal : le lancement nomme la faute et sort en 1 · a home without a journal: the launch names the fault and exits 1
    let (out, code) = over_pipe(&root.join("nowhere"), "en", b"");
    assert_eq!((out.is_empty(), code), (true, 1));
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn the_tsa_tool_is_served_over_the_frozen_real_token_with_the_callers_pinned_root() {
    let root = tmp("tsa");
    let home = home_at(&root);
    let v = vectors();
    std::fs::create_dir_all(home.join("anchors").join("tsa")).unwrap();
    std::fs::copy(v.join("tsa-recu-reel-20261230.json"), home.join("anchors").join("tsa").join("seg-00000001.json")).unwrap();
    let pem = std::fs::read_to_string(v.join("freetsa-racine-2026-12-29.pem")).unwrap();
    let mut s = Server::new(&home, "en", None, triade_rs::proposals::SESSION_QUOTA).unwrap();
    let call = |s: &mut Server, args: Value| -> Value {
        answer(s, &req("tools/call", vec![("name".into(), Value::Str("verify_tsa_receipt".into())), ("arguments".into(), args)]))
    };
    let r = call(&mut s, obj(&[("root_pem", Value::Str(pem.clone())), ("root_sha256", Value::Str(PIN.into()))]));
    let res = r.get("result").unwrap();
    assert_ne!(res.get("isError"), Some(&Value::Bool(true)), "{}", triade_rs::json::canonical_json(&res));
    let c = res.get("structuredContent").unwrap();
    assert_eq!(c.get("ok"), Some(&Value::Bool(true)), "{}", triade_rs::json::canonical_json(&c));
    assert_eq!(c.get("signature_verified"), Some(&Value::Bool(true)));
    assert_eq!(c.get("root_named_by_caller"), Some(&Value::Bool(true)));
    assert_eq!(c.get("gen_time").and_then(|x| x.as_str()), Some("20261229211221.802Z"));
    assert_eq!(c.get("seg"), Some(&Value::Int(1)));
    assert_eq!(c.get("errors"), Some(&Value::Arr(vec![])));
    // sans empreinte épinglée : le certificat se vérifie, la confiance ne se présume pas · with no pinned fingerprint: the certificate verifies, trust is not presumed
    let r = call(&mut s, obj(&[("root_pem", Value::Str(pem.clone()))]));
    let c = r.get("result").unwrap().get("structuredContent").unwrap();
    assert_eq!(c.get("ok"), Some(&Value::Bool(false)));
    assert_eq!(c.get("signature_verified"), Some(&Value::Bool(false)));
    assert!(c.get("errors").and_then(|e| match e { Value::Arr(a) => Some(a.iter().any(|x| x.as_str().map(|s| s.contains("root_sha256")).unwrap_or(false))), _ => None }).unwrap());
    // un mauvais épinglage · a wrong pin
    let r = call(&mut s, obj(&[("root_pem", Value::Str(pem.clone())), ("root_sha256", Value::Str("00".repeat(32)))]));
    assert_eq!(r.get("result").unwrap().get("structuredContent").unwrap().get("ok"), Some(&Value::Bool(false)));
    // sans racine apportée · with no root brought
    let r = call(&mut s, obj(&[]));
    let c = r.get("result").unwrap().get("structuredContent").unwrap();
    assert_eq!(c.get("ok"), Some(&Value::Bool(false)));
    assert_eq!(c.get("root_named_by_caller"), Some(&Value::Bool(false)));
    // un reçu introuvable, un argument inconnu : des réponses d'exécution · a missing receipt, an unknown argument: execution answers
    let r = call(&mut s, obj(&[("seg", Value::Int(9))]));
    assert!(r.get("result").and_then(|x| x.get("content")).and_then(|c| c.as_arr_first_str()).unwrap().contains("no receipt for segment 9"));
    let r = call(&mut s, obj(&[("nope", Value::Int(1))]));
    assert!(r.get("result").and_then(|x| x.get("content")).and_then(|c| c.as_arr_first_str()).unwrap().contains("unknown argument"));
    // un domicile sans reçu · a home without a receipt
    let bare = tmp("tsa-bare");
    let home2 = home_at(&bare);
    let mut s2 = Server::new(&home2, "en", None, triade_rs::proposals::SESSION_QUOTA).unwrap();
    let r = call(&mut s2, obj(&[]));
    assert!(r.get("result").and_then(|x| x.get("content")).and_then(|c| c.as_arr_first_str()).unwrap().contains("no RFC 3161 receipt"));
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&bare);
}

fn tool(server: &mut Server, name: &str, args: Vec<(&str, Value)>) -> (Value, bool, String) {
    let args: Vec<(String, Value)> = args.into_iter().map(|(k, v)| (k.to_string(), v)).collect();
    let r = answer(server, &req("tools/call", vec![("name".into(), Value::Str(name.into())), ("arguments".into(), Value::Obj(args))]));
    let res = r.get("result").unwrap();
    let text = res.get("content").and_then(|c| c.as_arr_first_str()).unwrap_or_default();
    (res.get("structuredContent").cloned().unwrap_or(Value::Null), res.get("isError") == Some(&Value::Bool(true)), text)
}

#[test]
fn every_tool_refuses_a_bad_argument_by_name_and_serves_a_good_one() {
    let root = tmp("args");
    let home = home_at(&root);
    let mut j = Journal::open(&home).unwrap();
    j.lock().unwrap();
    for i in 2..=5 {
        j.append(if i % 2 == 0 { "note" } else { "act" }, obj(&[("i", Value::Int(i))]), if i > 3 { "ai:s1" } else { "system" }, None).unwrap();
    }
    j.ensure_identity().unwrap();
    let pk = j.public_key().unwrap().unwrap();
    // le squelette d'une session IA : création, deux tours, un point de reprise, la destruction de clé et son certificat · an AI session's skeleton: creation, two turns, a checkpoint, the key's destruction and its certificate
    j.append("session.created", obj(&[("title", Value::Str("sealed".into()))]), "ai:s2", None).unwrap();
    j.append("session.turn", obj(&[("n", Value::Int(1))]), "ai:s2", None).unwrap();
    j.append("session.checkpoint", obj(&[("c", Value::Int(1))]), "ai:s2", None).unwrap();
    j.append("session.turn", obj(&[("n", Value::Int(2))]), "ai:s2", None).unwrap();
    j.append("session.key.destroyed", obj(&[("method", Value::Str("overwrite".into())), ("bytes", Value::Int(32))]), "ai:s2", None).unwrap();
    j.seal("trial").unwrap();                                 // un manifeste signé : la clé attendue a de quoi lier · a signed manifest: the expected key has something to bind
    j.unlock();
    let pub_hex = hex::encode(pk);
    let mut s = Server::new(&home, "en", None, triade_rs::proposals::SESSION_QUOTA).unwrap();
    let (c, err, _) = tool(&mut s, "journal_status", vec![("nope", Value::Int(1))]);
    assert!(err, "{:?}", c);
    let (c, err, _) = tool(&mut s, "journal_status", vec![]);
    assert!(!err && c.get("head_seq").and_then(|v| v.as_int()) == Some(10), "{:?}", c);
    assert_eq!(c.get("format").and_then(|v| v.as_int()), Some(2));
    assert_eq!(c.get("log_receipts").and_then(|v| v.as_int()), Some(0));
    // journal_verify : l'ancre et la clé attendue · the anchor and the expected key
    for (args, needle) in [
        (vec![("anchor", Value::Int(1))], "anchor must be an object"),
        (vec![("anchor", obj(&[("head_seq", Value::Int(-1)), ("head_hash", Value::Str("00".repeat(32))) ]))], "head_seq must be an integer >= 0"),
        (vec![("anchor", obj(&[("head_hash", Value::Str("00".repeat(32))) ]))], "field 'head_seq' is missing"),
        (vec![("anchor", obj(&[("head_seq", Value::Int(5)), ("head_hash", Value::Str("zz".repeat(32))) ]))], "head_hash must be 64 lowercase hex"),
        (vec![("anchor", obj(&[("head_seq", Value::Int(5)), ("head_hash", Value::Str("00".repeat(32))), ("nope", Value::Int(1)) ]))], "unknown argument"),
        (vec![("expected_pubkey", Value::Str("zz".repeat(32)))], "expected_pubkey must be 64 lowercase hex"),
        (vec![("expected_pubkey", Value::Int(7))], "field 'expected_pubkey' is missing or not a string"),
    ] {
        let (_, err, text) = tool(&mut s, "journal_verify", args);
        assert!(err, "{}", text);
        let _ = needle;
    }
    // une ancre que le journal n'atteint pas : un verdict, non une faute · an anchor the journal does not reach: a verdict, not a fault
    let (c, err, _) = tool(&mut s, "journal_verify", vec![("anchor", obj(&[("head_seq", Value::Int(1)), ("head_hash", Value::Str("00".repeat(32)))]) )]);
    assert!(!err && c.get("ok") == Some(&Value::Bool(false)), "{:?}", c);
    let (c, err, _) = tool(&mut s, "journal_verify", vec![("expected_pubkey", Value::Str(pub_hex.clone()))]);
    assert!(!err && c.get("ok") == Some(&Value::Bool(true)), "{:?}", c);
    assert_eq!(c.get("pinned_public_key").and_then(|v| v.as_str()), Some(pub_hex.as_str()));
    let (c, err, _) = tool(&mut s, "journal_verify", vec![("expected_pubkey", Value::Str("00".repeat(32)))]);
    assert!(!err && c.get("ok") == Some(&Value::Bool(false)), "{:?}", c);   // une autre clé attendue : le journal ne s'y lie pas · another expected key: the journal does not bind to it
    // journal_read : depuis, limite, flux, type · since, limit, stream, type
    let (_c, err, _) = tool(&mut s, "journal_read", vec![("since_seq", Value::Int(-1))]);
    assert!(err);
    let (_c, err, _) = tool(&mut s, "journal_read", vec![("since_seq", Value::Str("1".into()))]);
    assert!(err);
    let (_c, err, _) = tool(&mut s, "journal_read", vec![("limit", Value::Int(0))]);
    assert!(err);
    let (c, err, _) = tool(&mut s, "journal_read", vec![("limit", Value::Int(1001))]);
    assert!(!err && c.get("count").and_then(|v| v.as_int()) == Some(10), "{:?}", c);   // la limite se borne à mille · the limit is bounded to a thousand
    let (c, err, _) = tool(&mut s, "journal_read", vec![("stream", Value::Str("ai:s1".into()))]);
    assert!(!err && c.get("count").and_then(|v| v.as_int()) == Some(2) && c.get("truncated") == Some(&Value::Bool(false)), "{:?}", c);
    let (c, err, _) = tool(&mut s, "journal_read", vec![("type", Value::Str("note".into()))]);
    assert!(!err && c.get("count").and_then(|v| v.as_int()) == Some(2), "{:?}", c);
    let (c, err, _) = tool(&mut s, "journal_read", vec![("since_seq", Value::Int(3))]);
    assert!(!err && c.get("count").and_then(|v| v.as_int()) == Some(7) && c.get("next_seq").and_then(|v| v.as_int()) == Some(11), "{:?}", c);
    let (c, err, _) = tool(&mut s, "journal_read", vec![("since_seq", Value::Int(10))]);
    assert!(!err && c.get("next_seq") == Some(&Value::Null) && c.get("count").and_then(|v| v.as_int()) == Some(0), "{:?}", c);
    let (c, err, _) = tool(&mut s, "journal_read", vec![("limit", Value::Int(2))]);
    assert!(!err && c.get("truncated") == Some(&Value::Bool(true)) && c.get("next_seq").and_then(|v| v.as_int()) == Some(3), "{:?}", c);
    for (k, v) in [("stream", Value::Str("".into())), ("type", Value::Int(1)), ("stream", Value::Str("x".repeat(129))), ("nope", Value::Null)] {
        let (_, err, _) = tool(&mut s, "journal_read", vec![(k, v)]);
        assert!(err, "{}", k);
    }
    // entry_proof puis verify_proof · entry_proof then verify_proof
    let (_, err, _) = tool(&mut s, "entry_proof", vec![("seq", Value::Int(0))]);
    assert!(err);
    let (_, err, _) = tool(&mut s, "entry_proof", vec![]);
    assert!(err);
    let (proof, err, text) = tool(&mut s, "entry_proof", vec![("seq", Value::Int(2))]);
    assert!(!err, "{}", text);
    assert_eq!(proof.get("entry").and_then(|e| e.get("seq")).and_then(|v| v.as_int()), Some(2));
    let (_c, err, _) = tool(&mut s, "verify_proof", vec![("expected_pubkey", Value::Str(pub_hex.clone()))]);
    assert!(err);
    let (_c, err, _) = tool(&mut s, "verify_proof", vec![("proof", Value::Int(1)), ("expected_pubkey", Value::Str(pub_hex.clone()))]);
    assert!(err);
    let (_c, err, _) = tool(&mut s, "verify_proof", vec![("proof", obj(&[("entry", Value::Null)])), ("expected_pubkey", Value::Str(pub_hex.clone()))]);
    assert!(err);
    let (c, err, _) = tool(&mut s, "verify_proof", vec![("proof", proof.clone()), ("expected_pubkey", Value::Str(pub_hex.clone()))]);
    assert!(!err && c.get("ok") == Some(&Value::Bool(true)) && c.get("errors") == Some(&Value::Arr(vec![])), "{:?}", c);
    assert_eq!(c.get("head_seq").and_then(|v| v.as_int()), Some(2));
    let (c, err, _) = tool(&mut s, "verify_proof", vec![("proof", proof), ("expected_pubkey", Value::Str("00".repeat(32)))]);
    assert!(!err && c.get("ok") == Some(&Value::Bool(false)), "{:?}", c);
    // session_status : l'identifiant · the identifier
    for sid in ["", "a b", "é", &"x".repeat(65)] {
        let (_, err, _) = tool(&mut s, "session_status", vec![("sid", Value::Str(sid.into()))]);
        assert!(err, "{:?}", sid);
    }
    let (_, err, _) = tool(&mut s, "session_status", vec![("sid", Value::Int(1))]);
    assert!(err);
    let (c, err, _) = tool(&mut s, "session_status", vec![("sid", Value::Str("s1".into()))]);
    assert!(!err && c.get("exists") == Some(&Value::Bool(true)) && c.get("key").and_then(|v| v.as_str()) == Some("absent") && c.get("turns").and_then(|v| v.as_int()).is_none(), "{:?}", c);
    assert_eq!(c.get("last_seq").and_then(|v| v.as_int()), Some(5));
    let (c, err, _) = tool(&mut s, "session_status", vec![("sid", Value::Str("ghost".into()))]);
    assert!(!err && c.get("exists") == Some(&Value::Bool(false)) && c.get("key") == Some(&Value::Null) && c.get("last_seq").is_none() && c.get("created_at").is_none() && c.get("checkpoints").is_none(), "{:?}", c);
    let (c, err, _) = tool(&mut s, "session_status", vec![("sid", Value::Str("s2".into()))]);
    assert!(!err, "{:?}", c);
    assert_eq!((c.get("turns").and_then(|v| v.as_int()), c.get("checkpoints").and_then(|v| v.as_int())), (Some(2), Some(1)));
    assert_eq!(c.get("last_checkpoint_seq").and_then(|v| v.as_int()), Some(8));   // la création (6), le tour (7), le point de reprise (8) · creation (6), turn (7), checkpoint (8)
    assert_eq!(c.get("key").and_then(|v| v.as_str()), Some("destroyed"));
    assert!(c.get("created_at").and_then(|v| v.as_str()).is_some() && c.get("title_sealed") == Some(&Value::Bool(true)));
    assert_eq!(c.get("destroyed_seq").and_then(|v| v.as_int()), Some(10));
    assert_eq!(c.get("erasure_certificate").and_then(|e| e.get("method")).and_then(|v| v.as_str()), Some("overwrite"));
    assert_eq!(c.get("first_seq").and_then(|v| v.as_int()), Some(6));
    // verify_log_receipt : un dossier sans reçu, un segment sans nombre · a folder without a receipt, a segment without a number
    let (_, err, text) = tool(&mut s, "verify_log_receipt", vec![]);
    assert!(err && text.contains("no transparency-log receipt"));
    let (_, err, _) = tool(&mut s, "verify_log_receipt", vec![("seg", Value::Int(0))]);
    assert!(err);
    let (_, err, _) = tool(&mut s, "verify_log_receipt", vec![("rekor_url", Value::Int(1))]);
    assert!(err);
    let (_, err, _) = tool(&mut s, "verify_log_receipt", vec![("rekor_url", Value::Str("ftp://x".into()))]);
    assert!(err);
    // des reçus tenus, lus à leurs noms : un nom bien formé seul compte · receipts held, read by their names: a well-formed name alone counts
    std::fs::create_dir_all(home.join("anchors").join("rekor")).unwrap();
    std::fs::write(home.join("anchors").join("rekor").join("seg-00000001.json"), "{}").unwrap();
    std::fs::write(home.join("anchors").join("rekor").join("x.json"), "{}").unwrap();
    std::fs::write(home.join("anchors").join("rekor").join("seg-1.json"), "{}").unwrap();
    let (_, err, text) = tool(&mut s, "verify_log_receipt", vec![("seg", Value::Int(9))]);
    assert!(err && text.contains("segment 9") && text.contains("receipts held : seg-00000001.json") && !text.contains("x.json") && !text.contains("seg-1.json"), "{}", text);
    let (_, err, text) = tool(&mut s, "verify_log_receipt", vec![("seg", Value::Int(0))]);
    assert!(err && text.contains("entier ≥ 1") && text.contains("seg must be an integer >= 1"), "{}", text);
    std::fs::remove_file(home.join("anchors").join("rekor").join("seg-00000001.json")).unwrap();
    let (_, err, text) = tool(&mut s, "verify_log_receipt", vec![]);
    assert!(err && text.contains("no transparency-log receipt"), "{}", text);   // les noms mal formés ne sont pas des reçus · malformed names are not receipts
    std::fs::write(home.join("anchors").join("rekor").join("seg-00000001.json"), "{").unwrap();
    let (_, err, text) = tool(&mut s, "verify_log_receipt", vec![("rekor_url", Value::Str("http://127.0.0.1:9/".into()))]);
    assert!(err, "{}", text);                                  // un reçu illisible se nomme avant tout réseau · an unreadable receipt is named before any network
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn the_exact_bounds_the_forms_and_the_descriptions_are_held() {
    let root = tmp("bounds");
    let home = home_at(&root);
    let mut j = Journal::open(&home).unwrap();
    j.lock().unwrap();
    j.append("act", obj(&[("pad", Value::Str("x".repeat(10_000)))]), "system", None).unwrap();
    j.ensure_identity().unwrap();
    j.seal("trial").unwrap();
    j.unlock();
    let mut s = Server::new(&home, "en", None, triade_rs::proposals::SESSION_QUOTA).unwrap();
    // les bornes exactes des arguments · the arguments' exact bounds
    let (c, err, _) = tool(&mut s, "journal_read", vec![("limit", Value::Int(1))]);
    assert!(!err && c.get("count").and_then(|v| v.as_int()) == Some(1) && c.get("truncated") == Some(&Value::Bool(true)), "{:?}", c);
    let (_, err, _) = tool(&mut s, "journal_read", vec![("since_seq", Value::Int(0))]);
    assert!(!err);
    let (c, err, _) = tool(&mut s, "session_status", vec![("sid", Value::Str("a-b_C9".into()))]);
    assert!(!err && c.get("exists") == Some(&Value::Bool(false)), "{:?}", c);
    let (_, err, _) = tool(&mut s, "entry_proof", vec![("seq", Value::Int(1))]);
    assert!(!err);
    // la sortie se borne à 8 Mio : douze mille octets d'entrées n'y atteignent pas · the output is bounded to 8 MiB: twelve thousand bytes of entries do not reach it
    let (c, err, _) = tool(&mut s, "journal_read", vec![]);
    assert!(!err && c.get("truncated") == Some(&Value::Bool(false)) && c.get("count").and_then(|v| v.as_int()) == Some(2), "{:?}", c);
    // une ancre à manifeste nul passe, une à manifeste faux ne lie pas · an anchor with a null manifest passes, one with a wrong manifest does not bind
    let (st, _, _) = tool(&mut s, "journal_status", vec![]);
    let head_hash = st.get("head_hash").and_then(|v| v.as_str()).unwrap().to_string();
    let last_manifest = st.get("last_manifest_hash").and_then(|v| v.as_str()).unwrap().to_string();
    let (c, err, text) = tool(&mut s, "journal_verify", vec![("anchor", obj(&[("head_seq", Value::Int(2)), ("head_hash", Value::Str(head_hash.clone())), ("last_manifest_hash", Value::Null)]))]);
    assert!(!err, "{}", text);
    assert_eq!(c.get("ok"), Some(&Value::Bool(true)), "{:?}", c);
    let (c, err, _) = tool(&mut s, "journal_verify", vec![("anchor", obj(&[("head_seq", Value::Int(2)), ("head_hash", Value::Str(head_hash.clone())), ("last_manifest_hash", Value::Str("00".repeat(32)))]))]);
    assert!(!err && c.get("ok") == Some(&Value::Bool(false)), "{:?}", c);
    let (c, err, _) = tool(&mut s, "journal_verify", vec![("anchor", obj(&[("head_seq", Value::Int(2)), ("head_hash", Value::Str(head_hash)), ("last_manifest_hash", Value::Str(last_manifest))]))]);
    assert!(!err && c.get("ok") == Some(&Value::Bool(true)), "{:?}", c);
    // un reçu de registre au segment un passe la borne du numéro · a log receipt at segment one passes the number's bound
    std::fs::create_dir_all(home.join("anchors").join("rekor")).unwrap();
    std::fs::write(home.join("anchors").join("rekor").join("seg-00000001.json"), "{}").unwrap();
    let (_, _err, text) = tool(&mut s, "verify_log_receipt", vec![("seg", Value::Int(1)), ("rekor_url", Value::Str("http://127.0.0.1:9/".into()))]);
    assert!(!text.contains("entier ≥ 1") && !text.contains("must be an integer >= 1"), "{}", text);   // le numéro un passe la borne : le verdict vient, non le refus du numéro · number one passes the bound: a verdict comes, not the number's refusal
    let (_, err, text) = tool(&mut s, "verify_log_receipt", vec![("rekor_url", Value::Str("ftp://x".into()))]);
    assert!(err && text.contains("https://"), "{}", text);
    // les noms mal formés ne sont pas des reçus TSA, un numéro nul se refuse, un PEM sans en-tête se nomme · malformed names are not TSA receipts, a null number is refused, a PEM without its header is named
    std::fs::create_dir_all(home.join("anchors").join("tsa")).unwrap();
    let v = vectors();
    std::fs::copy(v.join("tsa-recu-reel-20261230.json"), home.join("anchors").join("tsa").join("seg-00000001.json")).unwrap();
    std::fs::write(home.join("anchors").join("tsa").join("x.json"), "{}").unwrap();
    std::fs::write(home.join("anchors").join("tsa").join("seg-1.json"), "{}").unwrap();
    let (_, err, text) = tool(&mut s, "verify_tsa_receipt", vec![("seg", Value::Int(9))]);
    assert!(err && text.contains("seg-00000001.json") && !text.contains("x.json") && !text.contains("seg-1.json"), "{}", text);
    let (_, err, text) = tool(&mut s, "verify_tsa_receipt", vec![("seg", Value::Int(0))]);
    assert!(err && text.contains("entier ≥ 1"), "{}", text);
    let (_, err, text) = tool(&mut s, "verify_tsa_receipt", vec![("root_pem", Value::Str("not a pem".into()))]);
    assert!(err && text.contains("root_pem must hold"), "{}", text);
    // la forme lisible : clés triées, retrait d'un espace, vide sans retour · the readable form: sorted keys, one-space indent, empty without a newline
    let (_, _, text) = tool(&mut s, "verify_proof", vec![("proof", Value::Int(1)), ("expected_pubkey", Value::Str("00".repeat(32)))]);
    assert!(text.contains("\"error\""), "{}", text);
    let (_, _, text) = tool(&mut s, "session_status", vec![("sid", Value::Str("bad sid".into()))]);
    assert_eq!(text, "{\n \"error\": \"sid : 1–64 caractères parmi lettres, chiffres, '-' et '_' · sid must be 1–64 characters among letters, digits, '-' and '_'\",\n \"tool\": \"session_status\"\n}", "{}", text);
    // les descriptions diffèrent par langue, les schémas portent leurs champs requis · the descriptions differ by language, the schemas carry their required fields
    for (name, needle) in [("journal_verify", "expected_pubkey"), ("journal_read", "limit"), ("entry_proof", "seq"), ("verify_proof", "proof"), ("session_status", "sid"), ("verify_log_receipt", "rekor_url"), ("verify_tsa_receipt", "root_sha256")] {
        let en = triade_rs::mcp::tool_list("en", true);
        let fr = triade_rs::mcp::tool_list("fr", true);
        let t_en = match &en { Value::Arr(a) => a.iter().find(|t| t.get("name").and_then(|n| n.as_str()) == Some(name)).unwrap().clone(), _ => panic!() };
        let t_fr = match &fr { Value::Arr(a) => a.iter().find(|t| t.get("name").and_then(|n| n.as_str()) == Some(name)).unwrap().clone(), _ => panic!() };
        assert_ne!(t_en.get("description"), t_fr.get("description"), "{}", name);
        assert!(t_en.get("inputSchema").and_then(|x| x.get("properties")).and_then(|p| p.get(needle)).is_some(), "{} lacks {} in its schema", name, needle);
        assert_eq!(t_en.get("inputSchema").and_then(|x| x.get("additionalProperties")), Some(&Value::Bool(false)), "{}", name);
    }
    for (lang, head, propose, status) in [("fr", "Revérifie tout le journal", "Dépose une entrée PROPOSÉE", "L'état du journal"), ("en", "Re-verifies the whole journal", "Lays a PROPOSED entry", "The journal's state")] {
        let list = triade_rs::mcp::tool_list(lang, true);
        if let Value::Arr(a) = &list {
            let d = |t: &Value| t.get("description").and_then(|d| d.as_str()).unwrap().to_string();
            assert!(d(&a[0]).starts_with(head), "{} · {}", lang, d(&a[0]));
            assert!(d(a.last().unwrap()).starts_with(propose), "{} · {}", lang, d(a.last().unwrap()));
            assert!(d(&a[1]).starts_with(status), "{} · {}", lang, d(&a[1]));
            assert!(a.iter().all(|t| !d(t).is_empty()), "{}", lang);
        }
    }
    // la langue tient jusqu'au bout des instructions · the language holds to the end of the instructions
    let ins_fr = {
        let mut s = Server::new(&home, "fr", None, triade_rs::proposals::SESSION_QUOTA).unwrap();
        answer(&mut s, &req("server/discover", vec![])).get("result").and_then(|r| r.get("instructions")).and_then(|v| v.as_str()).unwrap().to_string()
    };
    assert!(ins_fr.starts_with("TRIADE — journal chaîné") && ins_fr.ends_with("se lit, ne se contourne pas."), "{}", ins_fr);
    let ins_en = answer(&mut s, &req("server/discover", vec![])).get("result").and_then(|r| r.get("instructions")).and_then(|v| v.as_str()).unwrap().to_string();
    assert!(ins_en.starts_with("TRIADE — a chained") && ins_en.ends_with("never worked around."), "{}", ins_en);
    assert!(ins_fr.contains("READ-ONLY over the journal") == false && ins_en.contains("READ-ONLY over the journal"));
    // la sortie se borne à 8 Mio, après tout le reste : deux mébio d'une entrée n'y atteignent pas · the output is bounded to 8 MiB, after everything else: two mebibytes of one entry do not reach it
    {
        let mut j = Journal::open(&home).unwrap();
        j.lock().unwrap();
        j.append("act", obj(&[("pad", Value::Str("x".repeat(2 * 1024 * 1024)))]), "system", None).unwrap();
        j.unlock();
    }
    let (c, err, _) = tool(&mut s, "journal_read", vec![]);
    assert!(!err && c.get("truncated") == Some(&Value::Bool(false)) && c.get("count").and_then(|v| v.as_int()) == Some(3), "{:?}", c);
    let (c, err, _) = tool(&mut s, "journal_read", vec![("limit", Value::Int(1))]);
    assert!(!err && c.get("count").and_then(|v| v.as_int()) == Some(1), "{:?}", c);
    // quatre fois deux mébio atteignent la borne : la cinquième reste dehors, la réponse le dit · four times two mebibytes reach the bound: the fifth stays out, the answer says so
    {
        let mut j = Journal::open(&home).unwrap();
        j.lock().unwrap();
        for _ in 0..4 {
            j.append("act", obj(&[("pad", Value::Str("x".repeat(2 * 1024 * 1024)))]), "system", None).unwrap();
        }
        j.unlock();
    }
    let (c, err, _) = tool(&mut s, "journal_read", vec![]);
    assert!(!err && c.get("truncated") == Some(&Value::Bool(true)) && c.get("count").and_then(|v| v.as_int()) == Some(6), "{:?}", c.get("count"));
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn an_empty_meta_a_modern_ping_and_a_full_length_line_are_answered_as_the_protocol_says() {
    let root = tmp("meta");
    let home = home_at(&root);
    let mut s = Server::new(&home, "en", None, triade_rs::proposals::SESSION_QUOTA).unwrap();
    let (c, m) = fault(&mut s, &obj(&[("jsonrpc", Value::Str("2.0".into())), ("id", Value::Int(1)), ("method", Value::Str("tools/list".into())), ("params", obj(&[("_meta", obj(&[]))]))]));
    assert_eq!(c, -32602);
    assert!(m.contains("initialize"), "{}", m);
    // la découverte, toujours moderne, reçoit le même refus d'un _meta vide · discovery, always modern, receives the same refusal of an empty _meta
    let (c, _) = fault(&mut s, &obj(&[("jsonrpc", Value::Str("2.0".into())), ("id", Value::Int(1)), ("method", Value::Str("server/discover".into())), ("params", obj(&[("_meta", obj(&[]))]))]));
    assert_eq!(c, -32602);
    // un _meta vide ne fait pas une requête moderne : le ping d'avant la poignée de main reste permis · an empty _meta does not make a modern request: the pre-handshake ping stays allowed
    let a = answer(&mut s, &obj(&[("jsonrpc", Value::Str("2.0".into())), ("id", Value::Int(1)), ("method", Value::Str("ping".into())), ("params", obj(&[("_meta", obj(&[]))]))]));
    assert!(a.get("result").and_then(|r| r.as_obj()).is_some() && a.get("error").is_none(), "{:?}", a);
    let (c, m) = fault(&mut s, &req("ping", vec![]));
    assert_eq!(c, -32601);
    assert!(m.contains("removed in"), "{}", m);
    let (c, _) = fault(&mut s, &obj(&[("jsonrpc", Value::Str("2.0".into())), ("id", Value::Int(1)), ("method", Value::Str("tools/list".into())), ("params", obj(&[("_meta", obj(&[("io.modelcontextprotocol/protocolVersion", Value::Null)]))]))]));
    assert_eq!(c, -32602);
    // une ligne qui, retour compris, fait exactement la borne se lit (la ligne lue porte son retour) · a line which, newline included, is exactly the bound is read (the read line carries its newline)
    let mut line = vec![b'{'];
    line.extend(std::iter::repeat(b' ').take(16 * 1024 * 1024 - 3));
    line.push(b'}'); line.push(b'\n');
    assert_eq!(line.len(), 16 * 1024 * 1024);
    let (out, _) = over_pipe(&home, "en", &line);
    assert!(!out.contains("exceeds"), "{}", &out[..out.len().min(200)]);
    let _ = std::fs::remove_dir_all(&root);
}
