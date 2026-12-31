//! La voie d'écriture gouvernée — la file des propositions, à l'identique de la référence Python
//! (`triade/proposals.py`) : mêmes fichiers, mêmes refus, mêmes actes.
//!
//! Un agent propose de SA clé de proposition ; la proposition signée entre dans une file HORS du journal,
//! sous les contrôles du modèle `triade/mcp-write-route.md` : schéma canonique versionné, signature à la clé
//! inscrite au registre, types et flux permis, aléa et numéro de séquence jamais vus, quotas horaires et
//! bornes de la file. Chaque appel — accepté ou refusé — se trace dans le journal des appels. Rien n'entre
//! au journal signé qu'au geste du porteur : `triade-rs proposals accept|reject|collect`.
//!
//! -----
//!
//! The governed write route — the proposals queue, identical to the Python reference
//! (`triade/proposals.py`): the same files, the same refusals, the same acts.
//!
//! An agent proposes with ITS proposal key; the signed proposal enters a queue OUTSIDE the journal under
//! the controls of `triade/mcp-write-route.md`. Every call — accepted or refused — is traced in the call
//! log. Nothing enters the signed journal but by the holder's gesture: `triade-rs proposals
//! accept|reject|collect`.
use crate::json::{canonical_json, parse_json, Value};
use crate::primitives::{ed25519_publickey, ed25519_sign, ed25519_verify, sha256};
use crate::write::{now, random_bytes};
use fs2::FileExt;
use std::fs::{read_dir, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::collections::BTreeMap;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const SCHEMA: &str = "triade/proposal/v1";
/// Ce qui se signe · what is signed.
pub const SIGNED: [&str; 7] = ["schema", "agent", "seq", "nonce", "type", "stream", "payload"];
pub const KEYS: [&str; 8] = ["schema", "agent", "seq", "nonce", "type", "stream", "payload", "sig"];
pub const MAX_SEQ: i64 = 2_i64.pow(53) - 1;
pub const NONCE_MEMORY: usize = 256;
pub const HOUR: i64 = 3600;
pub const QUOTA_ENTRIES_PER_HOUR: i64 = 60;
pub const QUOTA_BYTES_PER_HOUR: i64 = 1 << 20;
pub const QUOTA_MAX_PAYLOAD: i64 = 64 << 10;
pub const MAX_PAYLOAD_BYTES: i64 = crate::write::MAX_PAYLOAD_BYTES as i64;
pub const MAX_PENDING: usize = 1000;
pub const MAX_PENDING_BYTES: u64 = 64 << 20;
pub const REFUSALS_ROTATE_BYTES: u64 = 1 << 20;
pub const COLLECT_CHUNK: usize = 500;
pub const LOCK_TIMEOUT: Duration = Duration::from_secs(10);

pub const REGISTRY: &str = "agents.json";
pub const STATE: &str = "state.json";
pub const STATE_TMP: &str = "state.json.tmp";
pub const LOCK: &str = ".lock";
pub const PENDING: &str = "pending";
pub const DONE: &str = "done";
pub const REFUSALS: &str = "refusals.jsonl";
pub const REFUSALS_OLD: &str = "refusals.1.jsonl";

pub const ACT_COUNTERSIGNED: &str = "proposal.countersigned";
pub const ACT_REJECTED: &str = "proposal.rejected";
pub const ACT_CALLS: &str = "proposals.calls";
pub const ACT_REGISTERED: &str = "agent.registered";
pub const ACT_REVOKED: &str = "agent.revoked";
pub const STREAM: &str = "proposals";

/// Un refus nommé · a named refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub reason: String,
    pub detail: String,
}

impl Refusal {
    fn new(reason: &str, detail: impl Into<String>) -> Refusal {
        Refusal { reason: reason.to_string(), detail: detail.into() }
    }

    /// Ce que la référence dit · what the reference says.
    pub fn sentence(&self) -> String {
        if self.detail.is_empty() { self.reason.clone() } else { format!("{}: {}", self.reason, self.detail) }
    }

}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.sentence())
    }
}

pub type R<T> = Result<T, Refusal>;

// ------------------------------------------------------------------------------------------ petites mains
fn s(text: &str) -> String {
    text.to_string()
}

fn is_ascii_class(c: char, first: bool) -> bool {
    c.is_ascii_alphanumeric() || (!first && matches!(c, '.' | '_' | '-'))
}

fn agent_id_ok(a: &str) -> bool {
    let mut chars = a.chars();
    !a.is_empty() && a.len() <= 64 && chars.next().is_some_and(|c| c.is_ascii_alphanumeric()) && chars.all(|c| is_ascii_class(c, false))
}

fn name_ok(n: &str) -> bool {
    let mut chars = n.chars();
    !n.is_empty() && n.len() <= 128 && chars.next().is_some_and(|c| c.is_ascii_alphanumeric())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '.' | '_' | '-'))
}

fn hex_ok(h: &str, n: usize) -> bool {
    h.len() == n && h.chars().all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
}

fn id_ok(id: &str) -> bool {
    hex_ok(id, 16)
}

fn decode_hex(h: &str) -> R<Vec<u8>> {
    hex::decode(h).map_err(|_| Refusal::new("bad_schema", "invalid hex"))
}

fn epoch() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// L'heure du serveur, en secondes · the server's time, in seconds.
pub fn epoch_public() -> i64 {
    epoch()
}

/// Les arguments de l'outil : `proposal` seul · the tool's arguments: `proposal` alone.
pub fn args_ok(args: &Value) -> Result<(), String> {
    let extra: Vec<&str> = args.as_obj().map(|pairs| pairs.iter().map(|(k, _)| k.as_str()).filter(|k| *k != "proposal").collect()).unwrap_or_default();
    if extra.is_empty() {
        Ok(())
    } else {
        Err(format!("unknown argument(s) {} — accepted: proposal", extra.join(", ")))
    }
}

fn with_mode(opts: &mut OpenOptions, mode: u32) -> &mut OpenOptions {
    opts.mode(mode)
}

fn obj(pairs: Vec<(String, Value)>) -> Value {
    Value::Obj(pairs)
}

/// Les paires de `b` entrent dans `a` (les siennes l'emportent) · the pairs of `b` enter `a` (its own prevail).
fn merge(a: &mut Value, b: &Value) {
    if let (Value::Obj(pa), Value::Obj(pb)) = (a, b) {
        for (k, v) in pb {
            set(pa, k, v.clone());
        }
    }
}

fn set(pairs: &mut Vec<(String, Value)>, key: &str, v: Value) {
    if let Some(p) = pairs.iter_mut().find(|(k, _)| k == key) {
        p.1 = v;
    } else {
        pairs.push((s(key), v));
    }
}

// ------------------------------------------------------------------------------------------ la forme signée
/// Le JSON canonique des sept champs signés · the canonical JSON of the seven signed fields.
pub fn signed_text(p: &Value) -> R<String> {
    let mut pairs = Vec::new();
    for k in SIGNED {
        pairs.push((s(k), p.get(k).cloned().ok_or_else(|| Refusal::new("bad_schema", format!("field '{}' is missing", k)))?));
    }
    Ok(canonical_json(&Value::Obj(pairs)))
}

/// Ce qui se signe et se vérifie · what is signed and verified.
pub fn message(p: &Value) -> R<Vec<u8>> {
    Ok(signed_text(p)?.into_bytes())
}

/// Seize hexes de l'empreinte du signé · sixteen hexes of the signed form's digest.
pub fn proposal_id(p: &Value) -> R<String> {
    Ok(hex::encode(sha256(&message(p)?)[..8].to_vec()))
}

/// La forme selon le schéma v1 — exactement, jamais réparée · the shape per schema v1 — exactly, never repaired.
pub fn validate_shape(p: &Value) -> R<()> {
    let Some(pairs) = p.as_obj() else { return Err(Refusal::new("bad_schema", "a proposal must be a JSON object")) };
    if pairs.len() != KEYS.len() || !KEYS.iter().all(|k| pairs.iter().any(|(kk, _)| kk == k)) {
        let mut got: Vec<&str> = pairs.iter().map(|(k, _)| k.as_str()).collect();
        got.sort_unstable();
        return Err(Refusal::new("bad_schema", format!("fields must be exactly {} — got {}", KEYS.join(", "), if got.is_empty() { "none".to_string() } else { got.join(", ") })));
    }
    if p.get("schema").and_then(|v| v.as_str()) != Some(SCHEMA) {
        return Err(Refusal::new("bad_schema", format!("schema must be {}", SCHEMA)));
    }
    let field = |k: &str, ok: fn(&str) -> bool, what: &str| -> R<()> {
        match p.get(k).and_then(|v| v.as_str()) {
            Some(v) if ok(v) => Ok(()),
            _ => Err(Refusal::new("bad_schema", format!("{} must match {}", k, what))),
        }
    };
    field("agent", agent_id_ok, "^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")?;
    field("type", name_ok, "^[A-Za-z0-9][A-Za-z0-9:._-]{0,127}$")?;
    field("stream", name_ok, "^[A-Za-z0-9][A-Za-z0-9:._-]{0,127}$")?;
    field("nonce", |v| hex_ok(v, 32), "^[0-9a-f]{32}$")?;
    field("sig", |v| hex_ok(v, 128), "^[0-9a-f]{128}$")?;
    match p.get("seq").and_then(|v| v.as_int()) {
        Some(n) if n >= 1 && n <= MAX_SEQ => {}
        _ => return Err(Refusal::new("bad_schema", format!("seq must be an integer in 1..{}", MAX_SEQ))),
    }
    if p.get("payload").and_then(|v| v.as_obj()).is_none() {
        return Err(Refusal::new("bad_schema", "payload must be an object"));
    }
    // un entier hors I-JSON dans la charge se refuse, comme à la lecture · an integer outside I-JSON in the payload is refused, as on reading
    if !crate::json::within_ijson(p) {
        return Err(Refusal::new("not_canonical", "integers beyond +/-(2^53-1) must travel as strings, not numbers"));
    }
    message(p)?;                                        // le signé se recalcule · the signed form recomputes
    Ok(())
}

/// La signature à la clé inscrite au registre · the signature against the registry's key.
pub fn check_signature(p: &Value, pubkey_hex: &str) -> R<bool> {
    let mut public = [0u8; 32];
    public.copy_from_slice(&decode_hex(pubkey_hex)?);
    let raw = decode_hex(p.get("sig").and_then(|v| v.as_str()).unwrap_or(""))?;
    if raw.len() != 64 {
        return Ok(false);
    }
    let mut sig = [0u8; 64];
    sig.copy_from_slice(&raw);
    Ok(ed25519_verify(&public, &message(p)?, &sig))
}

pub fn payload_bytes(p: &Value) -> R<usize> {
    Ok(canonical_json(p.get("payload").ok_or_else(|| Refusal::new("bad_schema", "payload is missing"))?).len())
}

/// L'état d'un agent : rejeu et fenêtre horaire · an agent's state: replay and the hourly window.
#[derive(Clone, Default)]
struct AgentState {
    last_seq: i64,
    nonces: Vec<String>,
    window: Vec<(i64, u64)>,
}

impl AgentState {
    fn from_value(v: Option<&Value>) -> AgentState {
        let mut st = AgentState::default();
        if let Some(v) = v {
            st.last_seq = v.get("last_seq").and_then(|x| x.as_int()).unwrap_or(0).max(0);
            if let Some(Value::Arr(a)) = v.get("nonces") {
                st.nonces = a.iter().filter_map(|x| x.as_str().map(s)).collect();
            }
            if let Some(Value::Arr(a)) = v.get("window") {
                st.window = a.iter().filter_map(|x| match x { Value::Arr(w) if w.len() == 2 => Some((w[0].as_int()?, w[1].as_int()? as u64)), _ => None }).collect();
            }
        }
        st
    }

    fn to_value(&self) -> Value {
        obj(vec![
            ("last_seq".into(), Value::Int(self.last_seq)),
            ("nonces".into(), Value::Arr(self.nonces.iter().map(|n| Value::Str(n.clone())).collect())),
            ("window".into(), Value::Arr(self.window.iter().map(|(t, b)| Value::Arr(vec![Value::Int(*t), Value::Int(*b as i64)])).collect())),
        ])
    }
}

fn agents_of(st: &Value) -> BTreeMap<String, AgentState> {
    let mut out = BTreeMap::new();
    if let Some(Value::Obj(pairs)) = st.get("agents") {
        for (k, v) in pairs {
            out.insert(k.clone(), AgentState::from_value(Some(v)));
        }
    }
    out
}

fn set_agents(st: &mut Value, agents: BTreeMap<String, AgentState>) {
    if let Value::Obj(pairs) = st {
        set(pairs, "agents", Value::Obj(agents.iter().map(|(k, v)| (k.clone(), v.to_value())).collect()));
    }
}

// ------------------------------------------------------------------------------------------ le registre — geste du porteur
pub fn registry_path(dir: &Path) -> PathBuf {
    dir.join(REGISTRY)
}

/// Le registre LU, jamais réparé · the registry READ, never repaired.
pub fn load_registry(dir: &Path) -> R<Value> {
    let raw = std::fs::read(registry_path(dir)).map_err(|e| Refusal::new("registry_unreadable", format!("{}: {}", REGISTRY, e)))?;
    parse_registry(&raw)
}

fn parse_registry(raw: &[u8]) -> R<Value> {
    let reg = parse_json(&String::from_utf8(raw.to_vec()).map_err(|_| Refusal::new("registry_invalid", format!("{} is not UTF-8", REGISTRY)))?)
        .map_err(|e| Refusal::new("registry_invalid", format!("{} is not JSON: {}", REGISTRY, e)))?;
    if reg.get("v").and_then(|v| v.as_int()) != Some(1) || reg.get("agents").and_then(|v| v.as_obj()).is_none() {
        return Err(Refusal::new("registry_invalid", format!("{} must be an object of v 1 with an 'agents' object", REGISTRY)));
    }
    for (aid, e) in reg.get("agents").and_then(|v| v.as_obj()).unwrap_or(&[]) {
        let ok = agent_id_ok(aid) && e.as_obj().is_some() && matches!(e.get("pubkey").and_then(|v| v.as_str()), Some(k) if hex_ok(k, 64));
        if !ok {
            return Err(Refusal::new("registry_invalid", format!("agent {}: a registered agent needs an identifier and a 64-lowercase-hex pubkey", aid)));
        }
    }
    Ok(reg)
}

fn fsync_dir(path: &Path) {
    crate::write::fsync_dir(path)
}

fn write_exclusive(path: &Path, data: &[u8], mode: u32) -> R<()> {
    let mut opts = OpenOptions::new();
    let mut fd = with_mode(&mut opts, mode).write(true).create_new(true).read(false).open(path).map_err(|e| Refusal::new("io_error", format!("{}: {}", path.display(), e)))?;
    fd.write_all(data).map_err(|e| Refusal::new("io_error", format!("{}: {}", path.display(), e)))?;
    fd.sync_all().map_err(|e| Refusal::new("io_error", format!("{}: {}", path.display(), e)))?;
    if let Some(parent) = path.parent() {
        fsync_dir(&crate::write::abspath(parent));
    }
    Ok(())
}

pub fn save_registry(dir: &Path, reg: &Value) -> R<()> {
    let path = registry_path(dir);
    let tmp = dir.join(format!("{}.tmp", REGISTRY));
    write_exclusive(&tmp, (crate::mcp::pretty_json(reg) + "\n").as_bytes(), 0o600)?;
    std::fs::rename(&tmp, &path).map_err(|e| Refusal::new("io_error", format!("{}: {}", path.display(), e)))?;
    fsync_dir(dir);
    Ok(())
}

/// Le dossier de la file, tel que le porteur le pose · the queue's directory as the holder lays it.
pub fn check_dir(dir: &Path) -> R<()> {
    if !dir.is_dir() {
        return Err(Refusal::new("no_proposals_dir", format!("{} is not a directory — 'triade-rs proposals register' founds it", dir.display())));
    }
    let mode = std::fs::metadata(dir).ok().map(|m| m.permissions().mode() & 0o777).unwrap_or(0);
    if mode != 0o700 {
        return Err(Refusal::new("bad_mode", format!("{} must bear mode 0700, not {:o}", dir.display(), mode)));
    }
    for sub in [PENDING, DONE] {
        if !dir.join(sub).is_dir() {
            return Err(Refusal::new("no_proposals_dir", format!("{} lacks its '{}' folder — 'triade-rs proposals register' founds it", dir.display(), sub)));
        }
    }
    Ok(())
}

/// Le dossier naît ici, au geste du porteur — jamais sous le serveur · the directory is born here, by the holder's gesture — never under the server.
pub fn found(dir: &Path) -> R<()> {
    std::fs::create_dir_all(dir).map_err(|e| Refusal::new("io_error", format!("{}: {}", dir.display(), e)))?;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).map_err(|e| Refusal::new("io_error", format!("{}: {}", dir.display(), e)))?;
    for sub in [PENDING, DONE] {
        std::fs::create_dir_all(dir.join(sub)).map_err(|e| Refusal::new("io_error", format!("{}: {}", dir.display(), e)))?;
        std::fs::set_permissions(dir.join(sub), std::fs::Permissions::from_mode(0o700)).map_err(|e| Refusal::new("io_error", format!("{}: {}", dir.display(), e)))?;
    }
    Ok(())
}

fn names_list(text: Option<&str>) -> R<Option<Value>> {
    match text {
        None => Ok(None),
        Some(t) if t.trim().is_empty() => Ok(None),
        Some(t) => {
            let mut names: Vec<String> = t.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect();
            names.sort();
            names.dedup();
            if let Some(bad) = names.iter().find(|n| !name_ok(n)) {
                return Err(Refusal::new("bad_schema", format!("{} is not a name matching ^[A-Za-z0-9][A-Za-z0-9:._-]{{0,127}}$", bad)));
            }
            Ok(Some(Value::Arr(names.iter().map(|n| Value::Str(n.clone())).collect())))
        }
    }
}

fn quota_in_range(k: &str, v: i64) -> R<i64> {
    let (lo, hi) = match k { "entries_per_hour" => (1, 100_000), "bytes_per_hour" => (1, 1 << 30), _ => (1, MAX_PAYLOAD_BYTES) };
    if lo <= v && v <= hi { Ok(v) } else { Err(Refusal::new("bad_quota", format!("{} must be an integer in {}..{}", k, lo, hi))) }
}

fn registry_entry(pubkey: &str, types: Option<Value>, streams: Option<Value>, entries_per_hour: i64, bytes_per_hour: i64, max_payload_bytes: i64) -> Value {
    obj(vec![
        ("pubkey".into(), Value::Str(pubkey.to_lowercase())),
        ("types".into(), types.unwrap_or(Value::Null)),
        ("streams".into(), streams.unwrap_or(Value::Null)),
        ("entries_per_hour".into(), Value::Int(entries_per_hour)),
        ("bytes_per_hour".into(), Value::Int(bytes_per_hour)),
        ("max_payload_bytes".into(), Value::Int(max_payload_bytes)),
        ("revoked".into(), Value::Null),
    ])
}

fn agent_entry(reg: &Value, agent: &str) -> Option<Value> {
    reg.get("agents").and_then(|a| a.get(agent)).cloned()
}

fn with_agent(reg: &Value, agent: &str, entry: Value) -> Value {
    let mut out = reg.clone();
    if let Value::Obj(pairs) = &mut out {
        let mut agents = match pairs.iter().find(|(k, _)| k == "agents").map(|(_, v)| v.clone()) {
            Some(Value::Obj(a)) => a,
            _ => Vec::new(),
        };
        set(&mut agents, agent, entry);
        set(pairs, "agents", Value::Obj(agents));
    }
    out
}

fn is_revoked(e: &Value) -> bool {
    match e.get("revoked") {
        Some(Value::Obj(_)) => true,
        _ => false,
    }
}

/// Inscrit un agent et sa clé de proposition · registers an agent and its proposal key.
pub fn register(dir: &Path, agent: &str, pubkey: &str, types: Option<&str>, streams: Option<&str>, entries_per_hour: i64, bytes_per_hour: i64, max_payload_bytes: i64, replace: bool) -> R<Value> {
    found(dir)?;
    if !agent_id_ok(agent) {
        return Err(Refusal::new("bad_agent", "an agent's identifier matches ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$"));
    }
    if !hex_ok(pubkey, 64) {
        return Err(Refusal::new("bad_pubkey", "a proposal public key is 64 lowercase hex characters"));
    }
    quota_in_range("entries_per_hour", entries_per_hour)?;
    quota_in_range("bytes_per_hour", bytes_per_hour)?;
    quota_in_range("max_payload_bytes", max_payload_bytes)?;
    let types = names_list(types)?;
    let streams = names_list(streams)?;
    let reg = if registry_path(dir).exists() { load_registry(dir)? } else { obj(vec![("v".into(), Value::Int(1)), ("agents".into(), obj(vec![]))]) };
    if agent_entry(&reg, agent).is_some() && !replace {
        return Err(Refusal::new("agent_exists", format!("{} is registered — revoke it, or register again with --replace", agent)));
    }
    let entry = registry_entry(pubkey, types, streams, entries_per_hour, bytes_per_hour, max_payload_bytes);
    save_registry(dir, &with_agent(&reg, agent, entry.clone()))?;
    Ok(entry)
}

/// Révoque seule la clé d'un agent · revokes one agent's key alone.
pub fn revoke(dir: &Path, agent: &str, reason: &str) -> R<Value> {
    let reg = load_registry(dir)?;
    let mut entry = agent_entry(&reg, agent).ok_or_else(|| Refusal::new("unknown_agent", format!("{} is not registered", agent)))?;
    if let Value::Obj(pairs) = &mut entry {
        set(pairs, "revoked", obj(vec![("at".into(), Value::Str(now())), ("reason".into(), Value::Str(s(reason)))]));
    }
    save_registry(dir, &with_agent(&reg, agent, entry.clone()))?;
    Ok(entry)
}

// ------------------------------------------------------------------------------------------ la file — sous le serveur
/// Ce que la file tient : propositions en attente, et leurs octets · what the queue holds: pending proposals, and their bytes.
fn pending_stats(dir: &Path) -> (usize, u64) {
    let mut count = 0;
    let mut bytes = 0;
    if let Ok(entries) = read_dir(dir.join(PENDING)) {
        for name in entries.flatten() {
            count += 1;
            if let Ok(m) = std::fs::metadata(name.path()) {
                bytes += m.len();
            }
        }
    }
    (count, bytes)
}

fn read_file(path: &Path) -> R<Vec<u8>> {
    std::fs::read(path).map_err(|e| Refusal::new("io_error", format!("{}: {}", path.display(), e)))
}

fn read_json_file(path: &Path) -> Option<Value> {
    std::fs::read(path).ok().and_then(|raw| String::from_utf8(raw).ok()).and_then(|text| parse_json(&text).ok())
}

/// La file, vue du serveur · the queue as the server sees it.
pub struct Queue {
    dir: PathBuf,
    folded: bool,
}

impl Queue {
    pub fn new(dir: &Path) -> Queue {
        Queue { dir: crate::write::abspath(dir), folded: false }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn log_full(&self) -> bool {
        match std::fs::metadata(self.dir.join(REFUSALS)) {
            Ok(m) => m.len() >= REFUSALS_ROTATE_BYTES && self.dir.join(REFUSALS_OLD).exists(),
            Err(_) => false,
        }
    }

    fn log(&self, line: &Value) -> R<()> {
        let path = self.dir.join(REFUSALS);
        let full = self.log_full() || std::fs::metadata(&path).map(|m| m.len() >= REFUSALS_ROTATE_BYTES).unwrap_or(false);
        if full {
            if self.dir.join(REFUSALS_OLD).exists() {
                return Err(Refusal::new("log_full", "the call log holds two generations: run 'triade-rs proposals collect'"));
            }
            std::fs::rename(&path, self.dir.join(REFUSALS_OLD)).map_err(|e| Refusal::new("io_error", e.to_string()))?;
        }
        let mut opts = OpenOptions::new();
        let mut fd = with_mode(&mut opts, 0o600).write(true).create(true).append(true).read(false).open(&path).map_err(|e| Refusal::new("io_error", format!("{}: {}", path.display(), e)))?;
        fd.write_all((canonical_json(line) + "\n").as_bytes()).map_err(|e| Refusal::new("io_error", e.to_string()))?;
        fd.sync_all().map_err(|e| Refusal::new("io_error", e.to_string()))?;
        Ok(())
    }

    fn blank() -> Value {
        obj(vec![("v".into(), Value::Int(1)), ("agents".into(), obj(vec![]))])
    }

    fn load_state(&self) -> R<Value> {
        let path = self.dir.join(STATE);
        match std::fs::read(&path) {
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(Queue::blank()),
            Err(e) => Err(Refusal::new("state_unreadable", format!("{}: {}", STATE, e))),
            Ok(raw) => {
                let st = parse_json(&String::from_utf8(raw.to_vec()).map_err(|_| Refusal::new("state_unreadable", format!("{} is not UTF-8: run 'triade-rs proposals collect' to rewrite it", STATE)))?)
                    .map_err(|_| Refusal::new("state_unreadable", format!("{} is not JSON: run 'triade-rs proposals collect' to rewrite it", STATE)))?;
                if st.get("v").and_then(|v| v.as_int()) != Some(1) || st.get("agents").and_then(|v| v.as_obj()).is_none() {
                    return Err(Refusal::new("state_unreadable", format!("{} must be an object of v 1 with an 'agents' object: run 'triade-rs proposals collect'", STATE)));
                }
                Ok(st)
            }
        }
    }

    /// La mémoire du rejeu se resserre sur les fichiers mêmes de la file : une proposition qui eut un fichier est vue, quand même
    /// son état serait perdu · the replay memory tightens on the queue's own files: a proposal that had a file is seen, even were its state lost.
    fn fold(&mut self, st: &mut Value) {
        if self.folded {
            return;
        }
        let mut agents = agents_of(st);
        for sub in [PENDING, DONE] {
            let Ok(entries) = read_dir(self.dir.join(sub)) else { continue };
            for name in entries.flatten() {
                let Some(p) = read_json_file(&name.path()) else { continue };
                if validate_shape(&p).is_err() {
                    continue;                           // un fichier illisible ne se répare pas ; il ne compte pas non plus · an unreadable file is not repaired; nor does it count
                }
                let (Value::Str(agent), Value::Int(seq), Value::Str(nonce)) = (p.get("agent").cloned().unwrap_or(Value::Null), p.get("seq").cloned().unwrap_or(Value::Null), p.get("nonce").cloned().unwrap_or(Value::Null)) else { continue };
                let a = agents.entry(agent).or_default();
                a.last_seq = a.last_seq.max(seq);
                if !a.nonces.contains(&nonce) {
                    a.nonces.push(nonce);
                    if a.nonces.len() > NONCE_MEMORY {
                        a.nonces.remove(0);
                    }
                }
            }
        }
        set_agents(st, agents);
        self.folded = true;
    }

    fn save_state(&self, st: &Value) -> R<()> {
        let tmp = self.dir.join(STATE_TMP);
        if tmp.exists() {
            let _ = std::fs::remove_file(&tmp);         // le reste d'une sauvegarde coupée — jamais lu · the leftover of a cut save — never read
        }
        write_exclusive(&tmp, (crate::mcp::pretty_json(st) + "\n").as_bytes(), 0o600)?;
        std::fs::rename(&tmp, self.dir.join(STATE)).map_err(|e| Refusal::new("io_error", e.to_string()))?;
        fsync_dir(&self.dir);
        Ok(())
    }

    /// Le verrou de la file : l'état se charge sous lui, ne se sauve qu'aux sorties normales · the queue's lock: the state loads under it, and saves only on normal exits.
    fn locked(&mut self, f: impl FnOnce(&mut Value) -> R<()>) -> R<()> {
        let mut opts = OpenOptions::new();
        let lock_path = self.dir.join(LOCK);
        let fd = with_mode(&mut opts, 0o600).read(true).write(true).create(true).truncate(false).open(&lock_path).map_err(|e| Refusal::new("io_error", format!("{}: {}", lock_path.display(), e)))?;
        let deadline = Instant::now() + LOCK_TIMEOUT;
        loop {
            match fd.try_lock_exclusive() {
                Ok(()) => break,
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    if Instant::now() > deadline {
                        return Err(Refusal::new("queue_busy", format!("another process holds the proposals queue (timeout {:.0}s)", LOCK_TIMEOUT.as_secs())));
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(e) => return Err(Refusal::new("io_error", e.to_string())),
            }
        }
        let r = (|| {
            let mut st = self.load_state()?;
            self.fold(&mut st);
            f(&mut st)?;
            self.save_state(&st)
        })();
        let _ = FileExt::unlock(&fd);
        r
    }

    pub fn pending_stats(&self) -> (usize, u64) {
        pending_stats(&self.dir)
    }

    /// La ligne de trace d'un appel · the trace line of a call.
    fn line(p: Option<&Value>) -> Value {
        let mut pairs = vec![("ts".into(), Value::Str(now()))];
        for k in ["agent", "seq", "nonce"] {
            pairs.push((s(k), p.and_then(|p| p.get(k)).cloned().unwrap_or(Value::Null)));
        }
        pairs.push(("id".into(), p.and_then(|p| proposal_id(p).ok()).map(Value::Str).unwrap_or(Value::Null)));
        Value::Obj(pairs)
    }

    fn closed(mut line: Value, accepted: bool, e: Option<&Refusal>) -> Value {
        if let Value::Obj(pairs) = &mut line {
            set(pairs, "accepted", Value::Bool(accepted));
            set(pairs, "reason", e.map(|e| Value::Str(e.reason.clone())).unwrap_or(Value::Null));
            set(pairs, "detail", e.map(|e| Value::Str(e.detail.chars().take(256).collect())).unwrap_or(Value::Str(s(""))));
        }
        line
    }

    /// Le refus se trace, puis se rend — le journal des appels déborde : le refus se dit, la file se ferme · the refusal is traced, then
    /// returned — the call log overflows: the refusal is said, the queue closes.
    fn refuse(&self, line: Value, e: Refusal) -> Refusal {
        match self.log(&Self::closed(line, false, Some(&e))) {
            Ok(()) => e,
            Err(full) => full,
        }
    }

    /// Une proposition entre dans la file, ou se refuse nommément — et se trace dans les deux cas · a proposal enters the queue, or is refused by name — and is traced either way.
    pub fn intake(&mut self, p: &Value, now_secs: i64) -> R<Value> {
        let mut line = Self::line(Some(p));
        if let Err(e) = validate_shape(p) {
            if let Value::Obj(pairs) = &mut line {
                let a = p.get("agent").and_then(|v| v.as_str()).filter(|a| agent_id_ok(a)).map(s).map(Value::Str).unwrap_or(Value::Null);
                set(pairs, "agent", a);
                for k in ["seq", "nonce", "id"] {
                    set(pairs, k, Value::Null);
                }
            }
            return Err(self.refuse(line, e));
        }
        match self.admit(p, now_secs) {
            Ok(pending) => {
                let out = obj(vec![
                    ("ok".into(), Value::Bool(true)),
                    ("id".into(), Value::Str(proposal_id(p)?)),
                    ("agent".into(), p.get("agent").cloned().unwrap_or(Value::Null)),
                    ("seq".into(), p.get("seq").cloned().unwrap_or(Value::Null)),
                    ("type".into(), p.get("type").cloned().unwrap_or(Value::Null)),
                    ("stream".into(), p.get("stream").cloned().unwrap_or(Value::Null)),
                    ("journal_written".into(), Value::Bool(false)),
                    ("pending".into(), Value::Int(pending as i64)),
                ]);
                self.log(&Self::closed(line, true, None))?;
                Ok(out)
            }
            Err(e) => Err(self.refuse(line, e)),
        }
    }

    fn admit(&mut self, p: &Value, now_secs: i64) -> R<usize> {
        if self.log_full() {
            return Err(Refusal::new("log_full", "the call log holds two generations: run 'triade-rs proposals collect'"));
        }
        let reg = load_registry(&self.dir)?;                        // registry_unreadable / registry_invalid se refusent nommément · refused by name
        let agent = p.get("agent").and_then(|v| v.as_str()).unwrap_or("");
        let e = agent_entry(&reg, agent).ok_or_else(|| Refusal::new("unknown_agent", format!("{} is not registered at {}", agent, REGISTRY)))?;
        if is_revoked(&e) {
            return Err(Refusal::new("revoked", format!("{} was revoked at {}", agent, e.get("revoked").and_then(|r| r.get("at")).and_then(|v| v.as_str()).unwrap_or(""))));
        }
        if !check_signature(p, e.get("pubkey").and_then(|v| v.as_str()).unwrap_or(""))? {
            return Err(Refusal::new("bad_signature", format!("the signature does not verify at {}'s registered key", agent)));
        }
        for (k, field) in [("types", "type"), ("streams", "stream")] {
            if let Some(Value::Arr(allowed)) = e.get(k) {
                let v = p.get(field).and_then(|v| v.as_str()).unwrap_or("");
                if !allowed.iter().any(|x| x.as_str() == Some(v)) {
                    return Err(Refusal::new("not_allowed", format!("{} is not among {}'s allowed {}", v, agent, k)));
                }
            }
        }
        let size = payload_bytes(p)? as u64;
        let max_payload = e.get("max_payload_bytes").and_then(|v| v.as_int()).unwrap_or(QUOTA_MAX_PAYLOAD) as u64;
        if size > max_payload {
            return Err(Refusal::new("payload_too_large", format!("{} bytes, {} allowed", size, max_payload)));
        }
        let seq = p.get("seq").and_then(|v| v.as_int()).unwrap_or(0);
        let nonce = s(p.get("nonce").and_then(|v| v.as_str()).unwrap_or(""));
        let agent_s = s(agent);
        let pid = proposal_id(p)?;
        let path = self.dir.join(PENDING).join(format!("{}.json", pid));
        let text = canonical_json(p) + "\n";
        let dir = self.dir.clone();
        self.locked(|st| {
            let mut agents = agents_of(st);
            let a = agents.entry(agent_s.clone()).or_default();
            if seq <= a.last_seq {
                return Err(Refusal::new("replay", format!("sequence {} already reached or passed ({}): sign a new proposal with the next number", seq, a.last_seq)));
            }
            if a.nonces.contains(&nonce) {
                return Err(Refusal::new("replay", "nonce already seen: sign a new proposal with a fresh nonce"));
            }
            let window: Vec<(i64, u64)> = a.window.iter().copied().filter(|(t, _)| now_secs - t < HOUR).collect();
            let entries_per_hour = e.get("entries_per_hour").and_then(|v| v.as_int()).unwrap_or(QUOTA_ENTRIES_PER_HOUR);
            if window.len() as i64 >= entries_per_hour {
                return Err(Refusal::new("quota", format!("{} entries in the hour, {} allowed: wait or ask the holder", window.len(), entries_per_hour)));
            }
            let bytes_per_hour = e.get("bytes_per_hour").and_then(|v| v.as_int()).unwrap_or(QUOTA_BYTES_PER_HOUR) as u64;
            let used: u64 = window.iter().map(|(_, b)| b).sum();
            if used + size > bytes_per_hour {
                return Err(Refusal::new("quota", format!("{} bytes in the hour, {} allowed: wait or ask the holder", used + size, bytes_per_hour)));
            }
            let (count, bytes) = pending_stats(&dir);
            if count + 1 > MAX_PENDING || bytes + size > MAX_PENDING_BYTES {
                return Err(Refusal::new("queue_full", format!("{} proposals pending ({} bytes): the holder reviews them with 'triade-rs proposals list'", count, bytes)));
            }
            write_exclusive(&path, text.as_bytes(), 0o600)?;
            // l'état avance APRÈS le fichier · the state advances AFTER the file
            a.last_seq = seq;
            a.nonces.push(nonce.clone());
            while a.nonces.len() > NONCE_MEMORY {
                a.nonces.remove(0);
            }
            a.window = window;
            a.window.push((now_secs, size));
            set_agents(st, agents);
            Ok(())
        })?;
        Ok(self.pending_stats().0)
    }
}

// ------------------------------------------------------------------------------------------ le jugement — geste du porteur
/// Ce que le porteur voit : la proposition relue, sa signature revérifiée au registre courant · what the holder sees: the proposal
/// re-read, its signature re-verified against the current registry.
pub fn review(p: &Value, reg: &Value) -> Value {
    fn invalid(why: &str, pid: Option<String>) -> Value {
        let mut pairs = vec![("valid".to_string(), Value::Bool(false)), ("why".to_string(), Value::Str(s(why)))];
        if let Some(pid) = pid {
            pairs.push(("id".to_string(), Value::Str(pid)));   // sans identifiant quand la forme ne se tient pas, comme la référence · no identifier when the shape does not hold, as the reference
        }
        Value::Obj(pairs)
    }
    if let Err(e) = validate_shape(p) {
        return invalid(&e.sentence(), None);
    }
    let Ok(pid) = proposal_id(p) else { return invalid("bad_schema: the signed form does not recompute", None) };
    let agent = p.get("agent").and_then(|v| v.as_str()).unwrap_or("");
    let e = reg.get("agents").and_then(|a| a.get(agent));
    let verdict = match e {
        None => Some(format!("unknown_agent: {} is no longer registered", agent)),
        Some(e) if is_revoked(e) => Some(format!("revoked: {} was revoked at {}", agent, e.get("revoked").and_then(|r| r.get("at")).and_then(|v| v.as_str()).unwrap_or(""))),
        Some(e) if !check_signature(p, e.get("pubkey").and_then(|v| v.as_str()).unwrap_or("")).unwrap_or(false) => Some(s("bad_signature: the signature does not verify at the registered key")),
        _ => None,
    };
    if let Some(w) = verdict {
        return invalid(&w, Some(pid));
    }
    obj(vec![
        ("valid".into(), Value::Bool(true)),
        ("why".into(), Value::Null),
        ("id".into(), Value::Str(pid)),
        ("agent".into(), Value::Str(s(agent))),
        ("seq".into(), p.get("seq").cloned().unwrap_or(Value::Null)),
        ("type".into(), p.get("type").cloned().unwrap_or(Value::Null)),
        ("stream".into(), p.get("stream").cloned().unwrap_or(Value::Null)),
        ("payload_bytes".into(), Value::Int(payload_bytes(p).unwrap_or(0) as i64)),
        ("payload".into(), p.get("payload").cloned().unwrap_or(Value::Null)),
    ])
}

fn pending_path(dir: &Path, pid: &str) -> R<PathBuf> {
    if !id_ok(pid) {
        return Err(Refusal::new("no_such_proposal", "a proposal is named by its sixteen-hex identifier"));
    }
    Ok(dir.join(PENDING).join(format!("{}.json", pid)))
}

pub fn read_proposal(dir: &Path, pid: &str) -> R<(PathBuf, Value)> {
    let path = pending_path(dir, pid)?;
    let raw = std::fs::read(&path).map_err(|_| Refusal::new("no_such_proposal", format!("{} is not pending", pid)))?;
    let p = parse_json(&String::from_utf8(raw.to_vec()).map_err(|_| Refusal::new("bad_schema", format!("{} is not UTF-8", path.display())))?)
        .map_err(|e| Refusal::new("bad_schema", format!("{} is not JSON: {}", path.display(), e)))?;
    // un fichier ne se nomme pas lui-même vrai : l'identifiant se recalcule · a file does not call itself true: the identifier recomputes
    let same_keys = p.as_obj().map(|pairs| pairs.len() == KEYS.len() && KEYS.iter().all(|k| pairs.iter().any(|(kk, _)| kk == k))).unwrap_or(false);
    if !same_keys || proposal_id(&p)? != pid {
        return Err(Refusal::new("bad_schema", format!("{} does not hold the proposal its name announces", path.display())));
    }
    Ok((path, p))
}

pub fn already_judged(j: &mut crate::write::Journal, pid: &str) -> R<Option<Value>> {
    let entries = j.entries().map_err(|e| Refusal::new("io_error", e))?;
    for e in entries {
        if matches!(e.get("type").and_then(|v| v.as_str()), Some(ACT_COUNTERSIGNED | ACT_REJECTED)) && e.get("payload").and_then(|p| p.get("id")).and_then(|v| v.as_str()) == Some(pid) {
            return Ok(Some(e));
        }
    }
    Ok(None)
}

fn judged_leftover(j: &mut crate::write::Journal, dir: &Path, pid: &str) -> R<Option<Value>> {
    let Some(prior) = already_judged(j, pid)? else { return Ok(None) };
    let pending = dir.join(PENDING).join(format!("{}.json", pid));
    if pending.exists() {
        let _ = std::fs::rename(&pending, dir.join(DONE).join(format!("{}.json", pid)));   // un reste de coupure après le geste · a leftover of a cut after the gesture
    }
    let out = obj(vec![("id".into(), Value::Str(s(pid))), ("status".into(), Value::Str(s("already_judged"))), ("act".into(), prior.get("type").cloned().unwrap_or(Value::Null)),
                       ("act_seq".into(), prior.get("seq").cloned().unwrap_or(Value::Null)), ("entry_seq".into(), prior.get("payload").and_then(|p| p.get("entry_seq")).cloned().unwrap_or(Value::Null))]);
    Ok(Some(out))
}

pub fn accept(j: &mut crate::write::Journal, dir: &Path, pid: &str) -> R<Value> {
    if let Some(prior) = judged_leftover(j, dir, pid)? {
        return Ok(prior);
    }
    let (path, p) = read_proposal(dir, pid)?;
    let reg = load_registry(dir)?;
    let v = review(&p, &reg);
    if v.get("valid") != Some(&Value::Bool(true)) {
        return Err(Refusal::new("refused", format!("{}: 'triade-rs proposals reject {} --reason …' records the refusal", v.get("why").and_then(|x| x.as_str()).unwrap_or(""), pid)));
    }
    let type_ = p.get("type").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let stream = p.get("stream").and_then(|v| v.as_str()).unwrap_or("system").to_string();
    let entry = j.append(&type_, p.get("payload").cloned().unwrap_or(Value::Null), &stream, None).map_err(|e| Refusal::new("io_error", e))?;
    let act = j.append(ACT_COUNTERSIGNED, obj(vec![
        ("id".into(), Value::Str(s(pid))), ("agent".into(), p.get("agent").cloned().unwrap_or(Value::Null)), ("pseq".into(), p.get("seq").cloned().unwrap_or(Value::Null)),
        ("nonce".into(), p.get("nonce").cloned().unwrap_or(Value::Null)), ("sig".into(), p.get("sig").cloned().unwrap_or(Value::Null)),
        ("entry_seq".into(), entry.get("seq").cloned().unwrap_or(Value::Null)), ("type".into(), p.get("type").cloned().unwrap_or(Value::Null)),
        ("stream".into(), p.get("stream").cloned().unwrap_or(Value::Null))]), STREAM, None).map_err(|e| Refusal::new("io_error", e))?;
    let _ = std::fs::rename(&path, dir.join(DONE).join(format!("{}.json", pid)));
    Ok(obj(vec![("id".into(), Value::Str(s(pid))), ("status".into(), Value::Str(s("accepted"))), ("entry_seq".into(), entry.get("seq").cloned().unwrap_or(Value::Null)),
                ("act_seq".into(), act.get("seq").cloned().unwrap_or(Value::Null)), ("type".into(), Value::Str(type_)), ("stream".into(), Value::Str(stream)),
                ("agent".into(), p.get("agent").cloned().unwrap_or(Value::Null))]))
}

pub fn reject(j: &mut crate::write::Journal, dir: &Path, pid: &str, reason: &str) -> R<Value> {
    if reason.is_empty() || reason.chars().count() > 512 {
        return Err(Refusal::new("bad_reason", "a rejection reason is 1..512 characters"));
    }
    if let Some(prior) = judged_leftover(j, dir, pid)? {
        return Ok(prior);
    }
    let (path, p) = read_proposal(dir, pid)?;
    let act = j.append(ACT_REJECTED, obj(vec![
        ("id".into(), Value::Str(s(pid))), ("agent".into(), p.get("agent").cloned().unwrap_or(Value::Null)), ("pseq".into(), p.get("seq").cloned().unwrap_or(Value::Null)),
        ("nonce".into(), p.get("nonce").cloned().unwrap_or(Value::Null)), ("sig".into(), p.get("sig").cloned().unwrap_or(Value::Null)), ("reason".into(), Value::Str(s(reason)))]), STREAM, None)
        .map_err(|e| Refusal::new("io_error", e))?;
    let _ = std::fs::rename(&path, dir.join(DONE).join(format!("{}.json", pid)));
    Ok(obj(vec![("id".into(), Value::Str(s(pid))), ("status".into(), Value::Str(s("rejected"))), ("act_seq".into(), act.get("seq").cloned().unwrap_or(Value::Null)),
                ("agent".into(), p.get("agent").cloned().unwrap_or(Value::Null))]))
}

/// La file telle que le porteur la relit · the queue as the holder re-reads it.
pub fn list_pending(dir: &Path) -> R<Vec<Value>> {
    let reg = load_registry(dir)?;
    let mut out = Vec::new();
    let mut names: Vec<String> = Vec::new();
    if let Ok(entries) = read_dir(dir.join(PENDING)) {
        for name in entries.flatten() {
            names.push(name.file_name().to_string_lossy().to_string());
        }
    }
    names.sort();
    for name in names {
        let path = dir.join(PENDING).join(&name);
        let item = match std::fs::read(&path) {
            Ok(raw) => {
                let unreadable = |why: &str| obj(vec![("file".into(), Value::Str(name.clone())), ("valid".into(), Value::Bool(false)), ("why".into(), Value::Str(s(why)))]);
                match String::from_utf8(raw) {
                    Err(_) => unreadable("unreadable: not UTF-8"),
                    Ok(text) => match parse_json(&text) {
                        Err(_) => unreadable("unreadable: not strict JSON"),
                        Ok(p) => {
                            let v = review(&p, &reg);
                            let mut pairs = match v { Value::Obj(pairs) => pairs, _ => Vec::new() };
                            pairs.retain(|(k, _)| k != "payload");
                            pairs.push(("file".into(), Value::Str(name.clone())));
                            // l'identifiant de la proposition, ou celui que son nom annonce · the proposal's identifier, or the one its name announces
                            let id = match pairs.iter().find(|(k, _)| k == "id") { Some((_, v)) => v.clone(), None => Value::Str(name.trim_end_matches(".json").to_string()) };
                            set(&mut pairs, "id", id);
                            Value::Obj(pairs)
                        }
                    },
                }
            }
            Err(_) => obj(vec![("file".into(), Value::Str(name.clone())), ("valid".into(), Value::Bool(false)), ("why".into(), Value::Str(s("unreadable")))]),
        };
        out.push(item);
    }
    Ok(out)
}

pub fn read_calls(dir: &Path) -> Vec<Value> {
    let mut out = Vec::new();
    for name in [REFUSALS_OLD, REFUSALS] {
        let path = dir.join(name);
        let Ok(raw) = std::fs::read(&path) else { continue };
        for line in raw.split(|b| *b == b'\n') {
            if line.is_empty() {
                continue;                             // une ligne coupée ne se répare pas · a torn line is not repaired
            }
            if let Ok(text) = String::from_utf8(line.to_vec()) {
                if let Ok(v) = parse_json(&text) {
                    out.push(v);
                }
            }
        }
    }
    out
}

/// Le porteur recueille le journal des appels au journal signé, puis le vide · the holder gathers the call log into the signed journal, then empties it.
pub fn collect(j: &mut crate::write::Journal, dir: &Path) -> R<Value> {
    let calls = read_calls(dir);
    let mut acts = 0;
    let mut chunks = calls.chunks(COLLECT_CHUNK);
    while let Some(chunk) = chunks.next() {
        let _ = j.append(ACT_CALLS, obj(vec![
            ("calls".into(), Value::Arr(chunk.to_vec())), ("first".into(), chunk[0].get("ts").cloned().unwrap_or(Value::Null)),
            ("last".into(), chunk[chunk.len() - 1].get("ts").cloned().unwrap_or(Value::Null)), ("count".into(), Value::Int(chunk.len() as i64))]), STREAM, None).map_err(|e| Refusal::new("io_error", e))?;
        acts += 1;
    }
    let path = dir.join(REFUSALS);
    if path.exists() {
        if let Ok(fd) = OpenOptions::new().write(true).open(&path) {      // tronqué, jamais retiré : le serveur y écrit encore · truncated, never removed: the server still writes there
            let _ = fd.set_len(0);
            let _ = fd.sync_all();
        }
    }
    let old = dir.join(REFUSALS_OLD);
    if old.exists() {
        let _ = std::fs::remove_file(&old);
    }
    // l'état se réécrit, nettoya de ses fenêtres closes ; illisible, il renaît de la file même · the state is rewritten, cleared of its closed windows; unreadable, it is reborn from the queue itself
    let now_secs = epoch();
    match Queue::new(dir).locked(|st| {
        let mut agents = agents_of(st);
        for a in agents.values_mut() {
            a.window.retain(|(t, _)| now_secs - t < HOUR);
        }
        set_agents(st, agents);
        Ok(())
    }) {
        Ok(()) => {}
        Err(e) if e.reason == "state_unreadable" => { repair_state(dir)?; }
        Err(e) => return Err(e),
    }
    Ok(obj(vec![("calls".into(), Value::Int(calls.len() as i64)), ("acts".into(), Value::Int(acts))]))
}

/// L'état renaît de la file même · the state is reborn from the queue itself.
pub fn repair_state(dir: &Path) -> R<Value> {
    let mut q = Queue::new(dir);
    q.folded = false;
    match q.locked(|_| Ok(())) {
        Ok(()) => {}
        Err(e) if e.reason == "state_unreadable" => {
            write_exclusive(&dir.join(STATE_TMP), (crate::mcp::pretty_json(&Queue::blank()) + "\n").as_bytes(), 0o600)?;
            let _ = std::fs::rename(dir.join(STATE_TMP), dir.join(STATE));      // l'état illisible s'efface AVANT le verrou suivant · the unreadable state vanishes BEFORE the next lock
            q.folded = false;
            q.locked(|_| Ok(()))?;
        }
        Err(e) => return Err(e),
    }
    Ok(obj(vec![("repaired".into(), Value::Bool(true))]))
}

// ------------------------------------------------------------------------------------------ l'agent signe — dans son bac
/// Une clé de proposition neuve · a fresh proposal key.
pub fn keygen(path: &Path) -> R<String> {
    let seed = random_bytes(32).map_err(|e| Refusal::new("io_error", e))?;
    let mut fixed = [0u8; 32];
    fixed.copy_from_slice(&seed);
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
        let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
    }
    write_exclusive(path, &fixed, 0o600).map_err(|e| if std::fs::metadata(path).is_ok() { Refusal::new("key_exists", format!("{} already exists — never overwritten", path.display())) } else { e })?;
    Ok(hex::encode(ed25519_publickey(&fixed)))
}

pub fn read_key(path: &Path) -> R<[u8; 32]> {
    let meta = std::fs::metadata(path).map_err(|e| Refusal::new("io_error", format!("{}: {}", path.display(), e)))?;
    if meta.len() != 32 {
        return Err(Refusal::new("bad_key", format!("a proposal key is 32 bytes, {} is not", path.display())));
    }
    if meta.permissions().mode() & 0o177 != 0 {
        return Err(Refusal::new("bad_key_mode", format!("{} must bear mode 0600 or stricter", path.display())));
    }
    let raw = read_file(path)?;
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&raw);
    Ok(seed)
}

/// Une proposition signée : la forme validée d'abord, la signature ensuite · a signed proposal: the shape validated first, the signature next.
pub fn sign(seed: &[u8; 32], agent: &str, seq: i64, type_: &str, payload: Value, stream: &str, nonce: Option<String>) -> R<Value> {
    let mut nonce_bytes = [0u8; 16];
    nonce_bytes.copy_from_slice(&random_bytes(16).map_err(|e| Refusal::new("io_error", e))?[..16]);
    let p = obj(vec![
        ("schema".into(), Value::Str(s(SCHEMA))), ("agent".into(), Value::Str(s(agent))), ("seq".into(), Value::Int(seq)),
        ("nonce".into(), Value::Str(nonce.unwrap_or_else(|| hex::encode(nonce_bytes)))), ("type".into(), Value::Str(s(type_))),
        ("stream".into(), Value::Str(s(stream))), ("payload".into(), payload), ("sig".into(), Value::Str("00".repeat(64))),
    ]);
    validate_shape(&p)?;
    let sig = ed25519_sign(seed, &message(&p)?);
    let mut out = p;
    if let Value::Obj(pairs) = &mut out {
        set(pairs, "sig", Value::Str(hex::encode(sig)));
    }
    Ok(out)
}

pub fn canonical(p: &Value) -> String {
    canonical_json(p) + "\n"
}

/// Le compteur de séquence de l'agent, dans son bac · the agent's sequence counter, in its sandbox.
pub fn next_seq(counter: &Path) -> R<i64> {
    let n: i64 = if counter.exists() {
        std::fs::read_to_string(counter).map_err(|_| Refusal::new("bad_counter", format!("{} does not hold an integer", counter.display())))?
            .trim().parse().map_err(|_| Refusal::new("bad_counter", format!("{} does not hold an integer", counter.display())))?
    } else {
        0
    };
    if !(0..MAX_SEQ).contains(&n) {
        return Err(Refusal::new("bad_counter", format!("{} must hold an integer in 0..{}", counter.display(), MAX_SEQ - 1)));
    }
    let mut fd = File::create(counter).map_err(|e| Refusal::new("io_error", e.to_string()))?;
    let _ = write!(fd, "{}\n", n + 1);
    Ok(n + 1)
}

// ------------------------------------------------------------------------------------------ la ligne de commande du porteur
/// `triade-rs proposals register|revoke|list|accept|reject|collect [--home DIR] [--dir DIR] [--agent ID] [--pubkey HEX] [--types a,b] [--streams a,b]
/// [--per-hour N] [--bytes-per-hour N] [--max-payload N] [--replace] [--id ID…] [--reason TEXT]` — puis `triade-rs propose keygen|sign …`.
pub fn run_command(cmd: &str, argv: &[String]) -> crate::write::CmdResult {
    let mut args: Vec<(String, String)> = Vec::new();
    let mut flags: Vec<String> = Vec::new();
    let mut ids: Vec<String> = Vec::new();
    let mut sub: Option<String> = None;
    let mut i = 0;
    while i < argv.len() {
        let tok = argv[i].as_str();
        if let Some(name) = tok.strip_prefix("--") {
            let name = format!("--{}", name);
            if ["--replace"].contains(&name.as_str()) {
                flags.push(name);
            } else {
                let v = argv.get(i + 1).ok_or_else(|| format!("{} demande une valeur · {} needs a value", name, name))?;
                args.push((name, v.clone()));
                i += 1;
            }
        } else if tok.starts_with('-') && tok.len() > 1 {
            return Err(format!("argument inconnu · unknown argument {}", tok));
        } else if sub.is_none() {
            sub = Some(tok.to_string());
        } else {
            ids.push(tok.to_string());
        }
        i += 1;
    }
    let get = |k: &str| args.iter().rev().find(|(f, _)| f == k).map(|(_, v)| v.as_str());
    let need = |k: &str| get(k).ok_or_else(|| format!("{} est exigé · {} is required", k, k));
    let dir_of = |home: &Path| get("--dir").map(PathBuf::from).unwrap_or_else(|| home.join("proposals"));
    let int_or = |k: &str, d: i64| -> Result<i64, String> {
        match get(k) { None => Ok(d), Some(v) => v.parse::<i64>().map_err(|_| format!("{} demande un entier · {} needs an integer", k, k)) }
    };
    let say = crate::write::say;
    let emit = crate::write::emit;
    let ok = std::process::ExitCode::SUCCESS;
    match (cmd, sub.as_deref()) {
        ("proposals", Some("register")) => {
            let home = PathBuf::from(need("--home")?);
            let dir = dir_of(&home);
            let agent = need("--agent")?;
            let e = register(&dir, agent, need("--pubkey")?, get("--types"), get("--streams"), int_or("--per-hour", QUOTA_ENTRIES_PER_HOUR)?, int_or("--bytes-per-hour", QUOTA_BYTES_PER_HOUR)?, int_or("--max-payload", QUOTA_MAX_PAYLOAD)?, flags.contains(&"--replace".to_string())).map_err(|e| e.sentence())?;
            let mut act_value = obj(vec![("agent".into(), Value::Str(s(agent)))]);
            merge(&mut act_value, &e);
            let mut j = crate::write::Journal::open(&home).map_err(|e| e.to_string())?;
            j.lock()?;
            let act = j.append(ACT_REGISTERED, act_value, STREAM, None)?;
            j.unlock();
            let key_head: String = e.get("pubkey").and_then(|v| v.as_str()).unwrap_or("").chars().take(16).collect();
            let seq = act.get("seq").and_then(|v| v.as_int()).unwrap_or(0);
            say(&format!("agent {} inscrit au registre des propositions (clé {}…), acte {} · agent {} registered at the proposals registry (key {}…), acte {}", agent, key_head, seq, agent, key_head, seq));
            let mut out = obj(vec![("agent".into(), Value::Str(s(agent))), ("dir".into(), Value::Str(dir.display().to_string())), ("act_seq".into(), act.get("seq").cloned().unwrap_or(Value::Null))]);
            merge(&mut out, &e);
            emit(&out);
            Ok(ok)
        }
        ("proposals", Some("revoke")) => {
            let home = PathBuf::from(need("--home")?);
            let dir = dir_of(&home);
            let agent = need("--agent")?;
            let e = revoke(&dir, agent, get("--reason").unwrap_or("")).map_err(|e| e.sentence())?;
            let mut j = crate::write::Journal::open(&home).map_err(|e| e.to_string())?;
            j.lock()?;
            let act = j.append(ACT_REVOKED, obj(vec![("agent".into(), Value::Str(s(agent))), ("reason".into(), Value::Str(s(get("--reason").unwrap_or("")))), ("at".into(), e.get("revoked").and_then(|r| r.get("at")).cloned().unwrap_or(Value::Null))]), STREAM, None)?;
            j.unlock();
            say(&format!("agent {} révoqué, acte {} · agent {} revoked, acte {}", agent, act.get("seq").and_then(|v| v.as_int()).unwrap_or(0), agent, act.get("seq").and_then(|v| v.as_int()).unwrap_or(0)));
            emit(&obj(vec![("agent".into(), Value::Str(s(agent))), ("dir".into(), Value::Str(dir.display().to_string())), ("act_seq".into(), act.get("seq").cloned().unwrap_or(Value::Null)), ("revoked".into(), e.get("revoked").cloned().unwrap_or(Value::Null))]));
            Ok(ok)
        }
        ("proposals", Some("list")) => {
            let dir = dir_of(&PathBuf::from(need("--home")?));
            let items = list_pending(&dir).map_err(|e| e.sentence())?;
            for it in &items {
                let mark = if it.get("valid") == Some(&Value::Bool(true)) { "valide · valid".to_string() } else { format!("REFUSÉE · REFUSED: {}", it.get("why").and_then(|v| v.as_str()).unwrap_or("")) };
                say(&format!("{}  {}  séq·seq {}  {}  {} o·B  {}", it.get("id").and_then(|v| v.as_str()).unwrap_or("?"), it.get("agent").and_then(|v| v.as_str()).unwrap_or("?"),
                              it.get("seq").and_then(|v| v.as_int()).map(|n| n.to_string()).unwrap_or_else(|| "?".into()), it.get("type").and_then(|v| v.as_str()).unwrap_or("?"),
                              it.get("payload_bytes").and_then(|v| v.as_int()).unwrap_or(0), mark));
            }
            say(&format!("la file tient {} proposition(s), dont {} valide(s) · the queue holds {} proposal(s), {} of them valid", items.len(), items.iter().filter(|i| i.get("valid") == Some(&Value::Bool(true))).count(), items.len(), items.iter().filter(|i| i.get("valid") == Some(&Value::Bool(true))).count()));
            emit(&obj(vec![("dir".into(), Value::Str(dir.display().to_string())), ("pending".into(), Value::Arr(items))]));
            Ok(ok)
        }
        ("proposals", Some("collect")) => {
            let home = PathBuf::from(need("--home")?);
            let dir = dir_of(&home);
            let mut j = crate::write::Journal::open(&home).map_err(|e| e.to_string())?;
            j.lock()?;
            let r = collect(&mut j, &dir).map_err(|e| e.sentence())?;
            j.unlock();
            say(&format!("{} appels recueillis au journal en {} actes · {} calls gathered into the journal in {} acts", r.get("calls").and_then(|v| v.as_int()).unwrap_or(0), r.get("acts").and_then(|v| v.as_int()).unwrap_or(0), r.get("calls").and_then(|v| v.as_int()).unwrap_or(0), r.get("acts").and_then(|v| v.as_int()).unwrap_or(0)));
            emit(&r);
            Ok(ok)
        }
        ("proposals", Some(sub @ ("accept" | "reject"))) => {
            let home = PathBuf::from(need("--home")?);
            let dir = dir_of(&home);
            if ids.is_empty() {
                return Err("accept et reject nomment au moins un identifiant · accept and reject name at least one identifier".into());
            }
            let reason = if sub == "reject" { need("--reason")? } else { "" };
            let mut j = crate::write::Journal::open(&home).map_err(|e| e.to_string())?;
            j.lock()?;
            let mut results = Vec::new();
            let mut all_ok = true;
            for pid in &ids {
                let r = if sub == "accept" { accept(&mut j, &dir, pid) } else { reject(&mut j, &dir, pid, reason) };
                match r {
                    Err(e) => {
                        say(&format!("Erreur : {} · Error: {}", e.sentence(), e.sentence()));
                        results.push(obj(vec![("id".into(), Value::Str(pid.clone())), ("status".into(), Value::Str(s("error"))), ("error".into(), Value::Str(e.sentence()))]));
                        all_ok = false;
                    }
                    Ok(r) => {
                        let status = r.get("status").and_then(|v| v.as_str()).unwrap_or("");
                        let line = if status == "already_judged" {
                            format!("proposition {} déjà jugée ({}, acte {}) · proposal {} already judged ({}, acte {})", pid, r.get("act").and_then(|v| v.as_str()).unwrap_or(""), r.get("act_seq").and_then(|v| v.as_int()).unwrap_or(0), pid, r.get("act").and_then(|v| v.as_str()).unwrap_or(""), r.get("act_seq").and_then(|v| v.as_int()).unwrap_or(0))
                        } else if sub == "accept" {
                            format!("proposition {} contresignée : entrée {}, acte {} · proposal {} countersigned: entry {}, acte {}", pid, r.get("entry_seq").and_then(|v| v.as_int()).unwrap_or(0), r.get("act_seq").and_then(|v| v.as_int()).unwrap_or(0), pid, r.get("entry_seq").and_then(|v| v.as_int()).unwrap_or(0), r.get("act_seq").and_then(|v| v.as_int()).unwrap_or(0))
                        } else {
                            format!("proposition {} refusée : acte {} · proposal {} rejected: acte {}", pid, r.get("act_seq").and_then(|v| v.as_int()).unwrap_or(0), pid, r.get("act_seq").and_then(|v| v.as_int()).unwrap_or(0))
                        };
                        say(&line);
                        results.push(r);
                    }
                }
            }
            j.unlock();
            emit(&obj(vec![("dir".into(), Value::Str(dir.display().to_string())), ("results".into(), Value::Arr(results))]));
            Ok(if all_ok { std::process::ExitCode::SUCCESS } else { std::process::ExitCode::from(1) })
        }
        ("propose", Some("keygen")) => {
            let path = PathBuf::from(need("--out")?);
            let pub_hex = keygen(&path).map_err(|e| e.sentence())?;
            say(&format!("clé de proposition posée en {} — clé publique : {} · proposal key laid at {} — public key: {}", path.display(), pub_hex, path.display(), pub_hex));
            println!("{}", pub_hex);
            Ok(ok)
        }
        ("propose", Some("sign")) => {
            let path = PathBuf::from(need("--key")?);
            let agent = need("--agent")?;
            let counter = get("--counter");
            let seq_text = get("--seq");
            if seq_text.is_none() == counter.is_none() {
                return Err("give one of --seq N or --counter FILE · donnez l'un de --seq N ou --counter FILE".into());
            }
            let seed = read_key(&path).map_err(|e| e.sentence())?;
            let seq = match (seq_text, counter) {
                (Some(t), _) => t.parse::<i64>().map_err(|_| format!("--seq demande un entier · needs an integer"))?,
                (None, Some(c)) => next_seq(Path::new(c)).map_err(|e| e.sentence())?,
                _ => unreachable!(),
            };
            let payload = match get("--json") {
                None => obj(vec![]),
                Some(text) => match parse_json(text).map_err(|e| e.to_string())? { v @ Value::Obj(_) => v, _ => return Err("--json doit tenir un objet · must hold an object".into()) },
            };
            let p = sign(&seed, agent, seq, need("--type")?, payload, get("--stream").unwrap_or("system"), None).map_err(|e| e.sentence())?;
            print!("{}", canonical(&p));
            Ok(ok)
        }
        _ => Err(format!("sous-commande inconnue · unknown subcommand {}", sub.unwrap_or_default())),
    }
}
