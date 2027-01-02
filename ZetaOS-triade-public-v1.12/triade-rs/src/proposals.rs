//! La voie d'écriture gouvernée — la file des propositions, à l'identique de la référence Python
//! (`triade/proposals.py`) : mêmes fichiers, mêmes refus, mêmes actes.
//!
//! Un agent propose de SA clé de proposition ; la proposition signée entre dans une file HORS du journal,
//! sous les contrôles du modèle `triade/mcp-write-route.md` : schéma canonique versionné, signature à la clé
//! inscrite au registre, types et flux permis, aléa et numéro de séquence jamais vus, quotas horaires et
//! bornes de la file. Chaque appel — accepté ou refusé — se trace dans le journal des appels. Rien n'entre
//! au journal signé qu'au geste du porteur : `triade-rs proposals accept|reject|collect`.
//!
//! LA SECONDE TRANCHE · THE SECOND TRANCHE
//! Les fichiers de la file sont scellés à une clef fondée au coffre du domicile par le porteur (`register`), jamais par le
//! serveur, qui la reçoit au lancement — par le descripteur hérité du lanceur (`TRIADE_QUEUE_KEY_FD`) quand il existe, sinon au
//! coffre — avant toute garde. Un quota borne les acceptations d'un lancement, dont le bilan entre au journal des appels à la
//! fin de l'entrée standard. La purge (`purge`) n'efface que des propositions JUGÉES au journal, après réécriture aléatoire ;
//! les manifestes de témoins (`witnesses`, `check-witnesses`) livrent à un tiers les (agent, séquence, identifiant, signature)
//! contresignés, signés par la clef du journal — deux manifestes qui disent deux identifiants sous un même (agent, séquence)
//! nomment une équivocation ; un signataire distinct du porteur, inscrit au registre (`register-signer`), contresigne de SA
//! clé (`countersign`) avant toute acceptation.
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
//!
//! THE SECOND TRANCHE
//! The queue's files are sealed at a key founded in the home's vault by the holder (`register`), never by the
//! server, which receives it at launch — through the launcher's inherited descriptor (`TRIADE_QUEUE_KEY_FD`) when
//! there is one, else at the vault — before any guard. A quota bounds one launch's acceptances, whose balance
//! enters the call log when the standard input ends. The purge erases only proposals JUDGED at the journal, after a
//! random rewriting; the witnesses' manifests hand a third party the countersigned (agent, sequence, identifier,
//! signature) tuples, signed by the journal's key — two manifests telling two identifiers under one (agent,
//! sequence) name an equivocation; a signer distinct from the holder, registered (`register-signer`),
//! countersigns with ITS key (`countersign`) before any acceptance.
use crate::json::{canonical_json, parse_json, Value};
use crate::primitives::{chacha20poly1305_decrypt, chacha20poly1305_encrypt, ed25519_publickey, ed25519_sign, ed25519_verify, sha256};
use crate::write::{now, random_bytes};
use fs2::FileExt;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{read_dir, DirBuilder, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::FromRawFd;
use std::path::{Path, PathBuf};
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
pub const SESSION_QUOTA: i64 = 200;                              // acceptations par lancement du serveur · acceptances per server launch
pub const SESSION_QUOTA_BOUND: (i64, i64) = (1, MAX_PENDING as i64);

pub const REGISTRY: &str = "agents.json";
pub const STATE: &str = "state.json";
pub const STATE_TMP: &str = "state.json.tmp";
pub const LOCK: &str = ".lock";
pub const PENDING: &str = "pending";
pub const DONE: &str = "done";
pub const REFUSALS: &str = "refusals.jsonl";
pub const REFUSALS_OLD: &str = "refusals.1.jsonl";

pub const QUEUE_KEY: &str = "queue.key";                         // dans le coffre du domicile · in the home's vault
pub const QUEUE_KEY_FD_ENV: &str = "TRIADE_QUEUE_KEY_FD";        // le descripteur hérité qui porte la clef · the inherited descriptor carrying the key
pub const QUEUE_MAGIC: &[u8] = b"TRIADE-Q1";                     // l'en-tête des fichiers chiffrés, et leur donnée associée · the encrypted files' header, and their associated data
pub const NONCE_BYTES: usize = 12;
pub const COUNTSIGN_SCHEMA: &str = "triade/countersign/v1";
pub const WITNESS_SCHEMA: &str = "triade/witnesses/v1";
pub const COUNTSIGN: &str = ".countersign";

pub const ACT_COUNTERSIGNED: &str = "proposal.countersigned";
pub const ACT_REJECTED: &str = "proposal.rejected";
pub const ACT_CALLS: &str = "proposals.calls";
pub const ACT_REGISTERED: &str = "agent.registered";
pub const ACT_REVOKED: &str = "agent.revoked";
pub const ACT_SIGNER_REGISTERED: &str = "signer.registered";
pub const ACT_SIGNER_REVOKED: &str = "signer.revoked";
pub const ACT_PURGED: &str = "proposals.purged";
pub const ACT_WITNESSES: &str = "witnesses.exported";
pub const ACT_QUEUE_ENCRYPTED: &str = "queue.encrypted";
pub const ACTS: [&str; 10] = [ACT_COUNTERSIGNED, ACT_REJECTED, ACT_CALLS, ACT_REGISTERED, ACT_REVOKED, ACT_SIGNER_REGISTERED, ACT_SIGNER_REVOKED, ACT_PURGED, ACT_WITNESSES, ACT_QUEUE_ENCRYPTED];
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

/// La phrase du système, sans son numéro — comme `exc.strerror` à la référence · the system's sentence, without its
/// number — as the reference's `exc.strerror`.
fn strerror(e: &std::io::Error) -> String {
    let text = e.to_string();
    match text.rfind(" (os error ") { Some(i) => text[..i].to_string(), None => text }
}

/// Un refus `io_error` à la forme de la référence · an `io_error` refusal in the reference's shape.
fn io_refusal(path: &Path, e: &std::io::Error) -> Refusal {
    Refusal::new("io_error", format!("{}: {}", path.display(), strerror(e)))
}

/// La vérité d'une valeur Python (`None`, faux, zéro, vide sont faux) — pour les champs lus, jamais réparés · the truth of a
/// Python value (`None`, false, zero, empty are false) — for fields read, never repaired.
fn truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) | Some(Value::Bool(false)) => false,
        Some(Value::Bool(true)) => true,
        Some(Value::Int(n)) => *n != 0,
        Some(Value::Str(s)) => !s.is_empty(),
        Some(Value::Arr(a)) => !a.is_empty(),
        Some(Value::Obj(o)) => !o.is_empty(),
    }
}

/// Un dossier en 0700, créé s'il manque (ses parents aussi) — comme `os.makedirs(…, mode=0o700, exist_ok=True)` · a 0700
/// directory, created when missing (its parents too) — as `os.makedirs(…, mode=0o700, exist_ok=True)`.
fn dir_0700(path: &Path) -> R<()> {
    if path.is_dir() {
        return Ok(());
    }
    let mut b = DirBuilder::new();
    b.recursive(true).mode(0o700);
    b.create(path).map_err(|e| io_refusal(path, &e))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).map_err(|e| io_refusal(path, &e))?;
    Ok(())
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

/// Les huit champs, exactement · the eight fields, exactly.
fn same_keys(p: &Value) -> bool {
    p.as_obj().map(|pairs| pairs.len() == KEYS.len() && KEYS.iter().all(|k| pairs.iter().any(|(kk, _)| kk == k))).unwrap_or(false)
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

/// Un fichier neuf, à la création exclusive — `O_EXCL` : un fichier déjà posé ne s'ouvre jamais · a new file, by exclusive
/// creation — `O_EXCL`: an already laid file never opens.
fn create_exclusive(path: &Path, mode: u32) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    with_mode(&mut opts, mode).write(true).create_new(true).read(false).open(path)
}

fn write_exclusive(path: &Path, data: &[u8], mode: u32) -> R<()> {
    let mut fd = create_exclusive(path, mode).map_err(|e| io_refusal(path, &e))?;
    fd.write_all(data).map_err(|e| io_refusal(path, &e))?;
    fd.sync_all().map_err(|e| io_refusal(path, &e))?;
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

// ------------------------------------------------------------------------------------------ la clef de la file — geste du porteur
/// La clef de la file vit au coffre du domicile, jamais dans la file · the queue key lives in the home's vault, never in the queue.
pub fn queue_key_path(home: &Path) -> PathBuf {
    home.join("keys").join(QUEUE_KEY)
}

/// La clef de la file naît au geste du porteur — 32 octets, 0600, création exclusive ; déjà posée, elle se lit, jamais ne se
/// remplace · the queue key is born by the holder's gesture — 32 bytes, 0600, exclusive creation; already laid, it is read,
/// never replaced.
pub fn found_queue_key(home: &Path) -> R<[u8; 32]> {
    dir_0700(&home.join("keys"))?;
    let path = queue_key_path(home);
    if path.exists() {
        return read_queue_key_file(&path);
    }
    let seed = random_bytes(32).map_err(|e| Refusal::new("io_error", e))?;
    match create_exclusive(&path, 0o600) {
        Ok(mut fd) => {
            fd.write_all(&seed).map_err(|e| io_refusal(&path, &e))?;
            fd.sync_all().map_err(|e| io_refusal(&path, &e))?;
            fsync_dir(&home.join("keys"));
        }
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {}   // deux fondations à la fois : la première fait foi · two foundations at once: the first rules
        Err(e) => return Err(io_refusal(&path, &e)),
    }
    read_queue_key_file(&path)
}

/// La clef de la file, 32 octets en 0600 ou plus strict · the queue key: 32 bytes at 0600 or stricter.
pub fn read_queue_key_file(path: &Path) -> R<[u8; 32]> {
    let meta = std::fs::metadata(path).map_err(|e| Refusal::new("no_queue_key", format!("{}: {} — 'triade proposals register' founds it", path.display(), strerror(&e))))?;
    if meta.len() != 32 {
        return Err(Refusal::new("bad_queue_key", format!("the queue key {} must hold 32 bytes, not {}", path.display(), meta.len())));
    }
    if meta.permissions().mode() & 0o177 != 0 {
        return Err(Refusal::new("bad_queue_key", format!("the queue key {} must bear mode 0600 or stricter", path.display())));
    }
    let raw = std::fs::read(path).map_err(|e| io_refusal(path, &e))?;
    let mut key = [0u8; 32];
    key.copy_from_slice(&raw);
    Ok(key)
}

/// La clef de la file, telle que le serveur la reçoit : par le descripteur hérité du lanceur quand il existe, sinon au coffre —
/// lu une fois, le descripteur se referme et la variable se dit · the queue key as the server receives it: through the
/// launcher's inherited descriptor when there is one, else at the vault — read once, the descriptor closes and the variable
/// is unspoken.
pub fn load_queue_key(home: &Path) -> R<[u8; 32]> {
    let fd_env = std::env::var(QUEUE_KEY_FD_ENV).ok().filter(|v| !v.is_empty());
    let key = load_queue_key_from(home, fd_env.as_deref())?;
    if fd_env.is_some() {
        std::env::remove_var(QUEUE_KEY_FD_ENV);
    }
    Ok(key)
}

/// [`load_queue_key`] sans l'environnement : la valeur du descripteur hérité se donne, rien ne se dit autour · [`load_queue_key`]
/// without the environment: the inherited descriptor's value is given, nothing is unspoken around.
pub fn load_queue_key_from(home: &Path, fd_env: Option<&str>) -> R<[u8; 32]> {
    let fd_env = fd_env.filter(|v| !v.is_empty());      // une chaîne vide est fausse, comme à la référence · an empty string is false, as the reference
    let Some(fd_env) = fd_env else { return read_queue_key_file(&queue_key_path(home)) };
    let fd: i32 = fd_env.trim().parse().map_err(|_| Refusal::new("bad_queue_key", format!("{} must be a descriptor number, not '{}'", QUEUE_KEY_FD_ENV, fd_env)))?;
    if fd < 3 {
        return Err(Refusal::new("bad_queue_key", format!("{} must name a descriptor above 2", QUEUE_KEY_FD_ENV)));
    }
    // SAFETY : le descripteur est celui que le lanceur a hérité au serveur — ouvert, lu une fois, refermé ici, et jamais
    // ailleurs ; le serveur n'en garde aucune copie · the descriptor is the one the launcher passed on to the server — opened,
    // read once, closed here, and nowhere else; the server keeps no copy of it
    let mut file = unsafe { File::from_raw_fd(fd) };
    let mut buf = [0u8; 33];
    let mut filled = 0usize;
    let read = loop {
        match file.read(&mut buf[filled..]) {
            Ok(0) => break Ok(filled),
            Ok(k) => {
                filled += k;
                if filled == buf.len() {
                    break Ok(filled);
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => break Err(e),
        }
    };
    drop(file);                                           // refermé, quoi qu'il en soit · closed, whatever came
    let n = read.map_err(|e| Refusal::new("bad_queue_key", format!("descriptor {}: {}", fd_env, strerror(&e))))?;
    if n != 32 {
        return Err(Refusal::new("bad_queue_key", format!("descriptor {} carries {} bytes, not 32", fd_env, n)));
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&buf[..32]);
    Ok(key)
}

/// Un fichier de la file : en-tête, aléa de 12 octets, chiffré et scellé à l'en-tête comme donnée associée · a queue file:
/// header, a 12-byte nonce, encrypted and sealed with the header as associated data.
pub fn seal_queue(key: &[u8; 32], plaintext: &[u8]) -> R<Vec<u8>> {
    let mut nonce = [0u8; NONCE_BYTES];
    nonce.copy_from_slice(&random_bytes(NONCE_BYTES).map_err(|e| Refusal::new("io_error", e))?[..NONCE_BYTES]);
    let sealed = chacha20poly1305_encrypt(key, &nonce, plaintext, QUEUE_MAGIC).map_err(|e| Refusal::new("io_error", e))?;
    let mut out = QUEUE_MAGIC.to_vec();
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&sealed);
    Ok(out)
}

/// Un fichier de la file relu : l'en-tête, l'aléa, le déchiffrement — un fichier altéré, d'une autre clef ou en clair se refuse
/// nommément · a queue file re-read: the header, the nonce, the decryption — an altered file, of another key or in the clear,
/// is refused by name.
pub fn open_queue(key: &[u8; 32], blob: &[u8]) -> R<Vec<u8>> {
    if blob.len() < QUEUE_MAGIC.len() + NONCE_BYTES + 16 || !blob.starts_with(QUEUE_MAGIC) {
        return Err(Refusal::new("ciphertext_bad", format!("not a sealed queue file (header {})", String::from_utf8_lossy(QUEUE_MAGIC))));
    }
    let mut nonce = [0u8; NONCE_BYTES];
    nonce.copy_from_slice(&blob[QUEUE_MAGIC.len()..QUEUE_MAGIC.len() + NONCE_BYTES]);
    chacha20poly1305_decrypt(key, &nonce, &blob[QUEUE_MAGIC.len() + NONCE_BYTES..], QUEUE_MAGIC)
        .map_err(|_| Refusal::new("ciphertext_bad", "the sealed queue file does not open at the queue key"))
}

/// Une file née sous la première tranche, en clair, se chiffre sur place au geste du porteur — seuls les fichiers lisibles en
/// clair bougent · a queue born under the first tranche, in the clear, is encrypted in place by the holder's gesture — only
/// the files readable in the clear move.
pub fn encrypt_clear_queue(dir: &Path, key: &[u8; 32]) -> R<usize> {
    let mut n = 0;
    for sub in [PENDING, DONE] {
        let d = dir.join(sub);
        if !d.is_dir() {
            continue;
        }
        let mut names: Vec<String> = Vec::new();
        for entry in read_dir(&d).map_err(|e| io_refusal(&d, &e))?.flatten() {
            names.push(entry.file_name().to_string_lossy().to_string());
        }
        names.sort();
        for name in names {
            let path = d.join(&name);
            let Ok(blob) = std::fs::read(&path) else { continue };
            if blob.starts_with(QUEUE_MAGIC) || !(name.ends_with(".json") && id_ok(&name[..name.len() - 5])) {
                continue;
            }
            let plain = match String::from_utf8(blob.clone()).ok().and_then(|text| parse_json(&text).ok()) {
                Some(p) if validate_shape(&p).is_ok() => (canonical_json(&p) + "\n").into_bytes(),
                _ => continue,                           // un fichier en clair illisible ne se répare pas · an unreadable clear file is not repaired
            };
            if plain != blob {
                continue;                                 // une forme non canonique ne se rejoue pas : le porteur la voit à la liste · a non-canonical form is not replayed
            }
            let tmp = d.join(format!("{}.tmp", name));
            write_exclusive(&tmp, &seal_queue(key, &plain)?, 0o600)?;
            std::fs::rename(&tmp, &path).map_err(|e| io_refusal(&path, &e))?;
            n += 1;
        }
    }
    Ok(n)
}

// ------------------------------------------------------------------------------------------ la frontière du serveur
fn pending_name_ok(rel: &str) -> bool {
    match rel.strip_prefix("pending/") {
        Some(name) => name.ends_with(".json") && id_ok(&name[..name.len() - 5]),
        None => false,
    }
}

fn queue_read_ok(rel: &str) -> bool {
    let Some(name) = rel.strip_prefix("pending/").or_else(|| rel.strip_prefix("done/")) else { return false };
    name.ends_with(".json") && id_ok(&name[..name.len() - 5])
}

fn countersign_ok(rel: &str) -> bool {
    match rel.strip_prefix("pending/") {
        Some(name) => name.ends_with(COUNTSIGN) && id_ok(&name[..name.len() - COUNTSIGN.len()]),
        None => false,
    }
}

/// Ce que le serveur peut toucher dans le dossier des propositions — et rien d'autre : écrire aux chemins nommés (l'état, son
/// reliquat, le verrou, la file, le journal des appels), renommer aux deux paires nommées, lire le registre, l'état, la file
/// et les contresignatures du signataire distinct · what the server may touch in the proposals directory — nothing else:
/// write the named paths (the state, its leftover, the lock, the queue, the call log), rename at the two named pairs, read
/// the registry, the state, the queue and the distinct signer's countersignatures.
#[derive(Debug, Clone)]
pub struct Allowance {
    dir: PathBuf,
}

impl Allowance {
    const RENAMES: [(&str, &str); 2] = [(STATE_TMP, STATE), (REFUSALS, REFUSALS_OLD)];
    const READABLE: [&str; 9] = ["", ".", PENDING, DONE, REGISTRY, STATE, LOCK, REFUSALS, REFUSALS_OLD];

    fn rel(&self, path: &Path) -> Option<String> {
        let p = crate::write::abspath(path);
        if p != self.dir && !p.starts_with(&self.dir) {
            return None;
        }
        Some(p.strip_prefix(&self.dir).ok()?.to_string_lossy().to_string())
    }

    /// Le renommage se juge à ses deux bouts · a rename is judged at both its ends.
    pub fn rename(&self, src: &Path, dst: &Path) -> bool {
        match (self.rel(src), self.rel(dst)) {
            (Some(a), Some(b)) => Self::RENAMES.contains(&(a.as_str(), b.as_str())),
            _ => false,
        }
    }

    /// Un chemin du dossier, en lecture ou en écriture (`open`, `replace`, `rename`, `remove`) · a path of the directory, for
    /// reading or writing (`open`, `replace`, `rename`, `remove`).
    pub fn allows(&self, path: &Path, writing: bool, op: &str) -> bool {
        let Some(rel) = self.rel(path) else { return false };
        if !writing {
            return Self::READABLE.contains(&rel.as_str()) || queue_read_ok(&rel) || countersign_ok(&rel);
        }
        if op == "remove" {
            return rel == STATE_TMP;
        }
        if op == "replace" || op == "rename" {
            return false;                                 // le renommage se juge à ses deux bouts · a rename is judged at both its ends
        }
        rel == STATE_TMP || rel == LOCK || rel == REFUSALS || pending_name_ok(&rel)   // l'état se lit, se renomme — jamais ne s'ouvre en écriture · the state is read, renamed — never opened for writing
    }
}

/// La frontière du serveur sur un dossier des propositions · the server's boundary over a proposals directory.
pub fn allowance(pdir: &Path) -> Allowance {
    Allowance { dir: crate::write::abspath(pdir) }
}

/// Le dossier de la file, tel que le porteur le pose · the queue's directory as the holder lays it.
pub fn check_dir(dir: &Path) -> R<()> {
    if !dir.is_dir() {
        return Err(Refusal::new("no_proposals_dir", format!("{} is not a directory — 'triade proposals register' founds it", dir.display())));
    }
    let mode = std::fs::metadata(dir).ok().map(|m| m.permissions().mode() & 0o777).unwrap_or(0);
    if mode != 0o700 {
        return Err(Refusal::new("bad_mode", format!("{} must bear mode 0700, not {:o}", dir.display(), mode)));
    }
    for sub in [PENDING, DONE] {
        if !dir.join(sub).is_dir() {
            return Err(Refusal::new("no_proposals_dir", format!("{} lacks its '{}' folder — 'triade proposals register' founds it", dir.display(), sub)));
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

/// La file, vue du serveur : l'entrée d'une proposition sous ses contrôles — fichiers scellés à la clef de la file, quota par
/// lancement · the queue as the server sees it: a proposal's intake under its controls — files sealed at the queue key, a quota
/// per launch.
pub struct Queue {
    dir: PathBuf,
    key: [u8; 32],
    session_quota: i64,
    /// Les acceptations de ce lancement · this launch's acceptances.
    pub session_accepted: i64,
    /// Les refus de ce lancement — hors quota compris · this launch's refusals — past the quota included.
    pub session_refused: i64,
    folded: bool,
    allow: Allowance,
}

impl Queue {
    /// La file à sa clef (32 octets) et à son quota par lancement (`1..=MAX_PENDING`) · the queue at its key (32 bytes) and its
    /// quota per launch (`1..=MAX_PENDING`).
    pub fn new(dir: &Path, key: &[u8], session_quota: i64) -> R<Queue> {
        if key.len() != 32 {
            return Err(Refusal::new("bad_queue_key", "a queue key is 32 bytes"));
        }
        if !(SESSION_QUOTA_BOUND.0..=SESSION_QUOTA_BOUND.1).contains(&session_quota) {
            return Err(Refusal::new("bad_session_quota", format!("a session quota is an integer in {}..{}", SESSION_QUOTA_BOUND.0, SESSION_QUOTA_BOUND.1)));
        }
        let mut fixed = [0u8; 32];
        fixed.copy_from_slice(key);
        let abs = crate::write::abspath(dir);
        Ok(Queue { dir: abs.clone(), key: fixed, session_quota, session_accepted: 0, session_refused: 0, folded: false, allow: Allowance { dir: abs } })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Le quota d'acceptations de ce lancement · this launch's quota of acceptances.
    pub fn session_quota(&self) -> i64 {
        self.session_quota
    }

    /// Le bilan d'un lancement, pour le journal des appels · a launch's balance, for the call log.
    pub fn session_line(&self) -> Value {
        obj(vec![
            ("kind".into(), Value::Str(s("session"))),
            ("ts".into(), Value::Str(now())),
            ("accepted".into(), Value::Int(self.session_accepted)),
            ("refused".into(), Value::Int(self.session_refused)),
            ("quota".into(), Value::Int(self.session_quota)),
        ])
    }

    /// La frontière : un chemin du dossier que l'allowance ne nomme pas ne se touche pas sous le serveur · the boundary: a path
    /// of the directory the allowance does not name is not touched under the server.
    fn at(&self, path: &Path, writing: bool, op: &str) -> R<()> {
        if self.allow.allows(path, writing, op) {
            Ok(())
        } else {
            Err(Refusal::new("io_error", format!("{}: the allowance of {} names it not", path.display(), self.dir.display())))
        }
    }

    /// Un fichier de la file, déchiffré et relu · a queue file, decrypted and re-read.
    fn read_queue_file(&self, path: &Path) -> R<Value> {
        let raw = std::fs::read(path).map_err(|e| io_refusal(path, &e))?;
        let plain = open_queue(&self.key, &raw)?;        // ciphertext_bad se refuse nommément · refused by name
        let text = String::from_utf8(plain).map_err(|_| Refusal::new("bad_schema", format!("{} is not JSON: not UTF-8", path.display())))?;
        let p = parse_json(&text).map_err(|e| Refusal::new("bad_schema", format!("{} is not JSON: {}", path.display(), e)))?;
        if !same_keys(&p) {
            return Err(Refusal::new("bad_schema", format!("{} does not hold a proposal of schema {}", path.display(), SCHEMA)));
        }
        Ok(p)
    }

    // -- le journal des appels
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
            let old = self.dir.join(REFUSALS_OLD);
            if old.exists() {
                return Err(Refusal::new("log_full", "the call log holds two generations: run 'triade proposals collect'"));
            }
            if !self.allow.rename(&path, &old) {
                return Err(Refusal::new("io_error", format!("{}: the allowance of {} names not this renaming", path.display(), self.dir.display())));
            }
            std::fs::rename(&path, &old).map_err(|e| io_refusal(&path, &e))?;   // la génération précédente attend le porteur · the previous generation awaits the holder
        }
        self.at(&path, true, "open")?;
        let mut opts = OpenOptions::new();
        let mut fd = with_mode(&mut opts, 0o600).write(true).create(true).append(true).read(false).open(&path).map_err(|e| io_refusal(&path, &e))?;
        fd.write_all((canonical_json(line) + "\n").as_bytes()).map_err(|e| io_refusal(&path, &e))?;
        fd.sync_all().map_err(|e| io_refusal(&path, &e))?;
        Ok(())
    }

    /// Le journal des appels, pour le bilan du lancement · the call log, for the launch's balance.
    pub(crate) fn log_line(&self, line: &Value) -> R<()> {
        self.log(line)
    }

    // -- l'état : rejeu et quotas
    fn blank() -> Value {
        obj(vec![("v".into(), Value::Int(1)), ("agents".into(), obj(vec![]))])
    }

    fn load_state(&self) -> R<Value> {
        let path = self.dir.join(STATE);
        self.at(&path, false, "open")?;
        match std::fs::read(&path) {
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(Queue::blank()),
            Err(e) => Err(Refusal::new("state_unreadable", format!("{}: {}", STATE, e))),
            Ok(raw) => {
                let st = parse_json(&String::from_utf8(raw.to_vec()).map_err(|_| Refusal::new("state_unreadable", format!("{} is not UTF-8: run 'triade proposals collect' to rewrite it", STATE)))?)
                    .map_err(|_| Refusal::new("state_unreadable", format!("{} is not JSON: run 'triade proposals collect' to rewrite it", STATE)))?;
                if st.get("v").and_then(|v| v.as_int()) != Some(1) || st.get("agents").and_then(|v| v.as_obj()).is_none() {
                    return Err(Refusal::new("state_unreadable", format!("{} must be an object of v 1 with an 'agents' object: run 'triade proposals collect'", STATE)));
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
            let d = self.dir.join(sub);
            if !d.is_dir() {
                continue;
            }
            let mut names: Vec<String> = Vec::new();
            for entry in read_dir(&d).into_iter().flatten().flatten() {
                names.push(entry.file_name().to_string_lossy().to_string());
            }
            names.sort();
            for name in names {
                if !(name.ends_with(".json") && id_ok(&name[..name.len() - 5])) {
                    continue;                           // un nom qui n'est pas celui d'une proposition ne se lit même pas · a name that is not a proposal's is not even read
                }
                let path = d.join(&name);
                let Ok(p) = self.at(&path, false, "open").and_then(|()| self.read_queue_file(&path)) else { continue };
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
            self.at(&tmp, true, "remove")?;
            let _ = std::fs::remove_file(&tmp);         // le reste d'une sauvegarde coupée — jamais lu · the leftover of a cut save — never read
        }
        write_exclusive(&tmp, (crate::mcp::pretty_json(st) + "\n").as_bytes(), 0o600)?;
        if !self.allow.rename(&tmp, &self.dir.join(STATE)) {
            return Err(Refusal::new("io_error", format!("{}: the allowance of {} names not this renaming", tmp.display(), self.dir.display())));
        }
        std::fs::rename(&tmp, self.dir.join(STATE)).map_err(|e| io_refusal(&tmp, &e))?;
        fsync_dir(&self.dir);
        Ok(())
    }

    /// Le verrou de la file : l'état se charge sous lui, ne se sauve qu'aux sorties normales · the queue's lock: the state loads under it, and saves only on normal exits.
    fn locked(&mut self, f: impl FnOnce(&mut Value) -> R<()>) -> R<()> {
        let lock_path = self.dir.join(LOCK);
        self.at(&lock_path, true, "open")?;
        let mut opts = OpenOptions::new();
        let fd = with_mode(&mut opts, 0o600).read(true).write(true).create(true).truncate(false).open(&lock_path).map_err(|e| io_refusal(&lock_path, &e))?;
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

    /// Le refus se trace, puis se rend — chaque refus compte au bilan du lancement ; le journal des appels déborde : le refus se
    /// dit, la file se ferme · the refusal is traced, then returned — every refusal counts in the launch's balance; the call log
    /// overflows: the refusal is said, the queue closes.
    fn refuse(&mut self, line: Value, e: Refusal) -> Refusal {
        self.session_refused += 1;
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
            return Err(Refusal::new("log_full", "the call log holds two generations: run 'triade proposals collect'"));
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
        // le quota du lancement se pose APRÈS les contrôles du registre, de la signature, des types et de la taille, AVANT le
        // verrou · the launch's quota is laid AFTER the registry, signature, types and size checks, BEFORE the lock
        if self.session_accepted >= self.session_quota {
            return Err(Refusal::new("quota_session", format!("{} proposals accepted in this session, {} allowed: the holder relaunches the server", self.session_accepted, self.session_quota)));
        }
        let seq = p.get("seq").and_then(|v| v.as_int()).unwrap_or(0);
        let nonce = s(p.get("nonce").and_then(|v| v.as_str()).unwrap_or(""));
        let agent_s = s(agent);
        let pid = proposal_id(p)?;
        let path = self.dir.join(PENDING).join(format!("{}.json", pid));
        let sealed = seal_queue(&self.key, (canonical_json(p) + "\n").as_bytes())?;
        self.at(&path, true, "open")?;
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
                return Err(Refusal::new("queue_full", format!("{} proposals pending ({} bytes): the holder reviews them with 'triade proposals list'", count, bytes)));
            }
            write_exclusive(&path, &sealed, 0o600)?;        // scellé à la clef de la file, 0600, création exclusive · sealed at the queue key, 0600, exclusive creation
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
        self.session_accepted += 1;                        // le lancement compte son acceptation · the launch counts its acceptance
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

/// Une proposition en file, déchiffrée à la clef de la file et relue · a queued proposal, decrypted at the queue key and re-read.
pub fn read_proposal(dir: &Path, pid: &str, key: &[u8; 32]) -> R<(PathBuf, Value)> {
    let path = pending_path(dir, pid)?;
    std::fs::read(&path).map_err(|_| Refusal::new("no_such_proposal", format!("{} is not pending", pid)))?;
    let q = Queue::new(dir, key, SESSION_QUOTA)?;
    let p = q.read_queue_file(&path);
    match p {
        // un fichier ne se nomme pas lui-même vrai : l'identifiant se recalcule · a file does not call itself true: the identifier recomputes
        Ok(p) if proposal_id(&p).map(|id| id == pid).unwrap_or(false) => Ok((path, p)),
        Ok(_) => Err(Refusal::new("bad_schema", format!("{} does not hold the proposal its name announces", path.display()))),
        Err(e) => Err(e),
    }
}

// ------------------------------------------------------------------------------------------ le signataire distinct — geste du signataire
/// Le signataire inscrit et non révoqué, s'il existe · the registered, unrevoked signer, if any.
pub fn signer_of(reg: &Value) -> Option<Value> {
    let s = reg.get("signer")?;
    let unrevoked = !truthy(s.get("revoked"));
    (unrevoked && matches!(s.get("pubkey").and_then(|v| v.as_str()), Some(k) if hex_ok(k, 64))).then(|| s.clone())
}

/// Une paire au sommet d'un registre · a pair at a registry's top.
fn set_top(reg: &mut Value, key: &str, v: Value) {
    if let Value::Obj(pairs) = reg {
        set(pairs, key, v);
    }
}

/// Le nom d'un signataire tel que la référence le dit (`None` sans nom) · a signer's name as the reference tells it (`None` without a name).
fn signer_name(s: &Value) -> String {
    s.get("name").and_then(|v| v.as_str()).map(|v| v.to_string()).unwrap_or_else(|| "None".to_string())
}

/// Inscrit le signataire distinct du porteur — un seul à la fois · registers the signer distinct from the holder — one at a time.
pub fn register_signer(dir: &Path, name: &str, pubkey: &str) -> R<Value> {
    found(dir)?;
    if !agent_id_ok(name) {
        return Err(Refusal::new("bad_signer", "a signer's name matches ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$"));
    }
    if !hex_ok(pubkey, 64) {
        return Err(Refusal::new("bad_pubkey", "a signer's public key is 64 lowercase hex characters"));
    }
    let mut reg = if registry_path(dir).exists() { load_registry(dir)? } else { obj(vec![("v".into(), Value::Int(1)), ("agents".into(), obj(vec![]))]) };
    if let Some(prior) = reg.get("signer").filter(|p| p.as_obj().is_some()) {
        if !truthy(prior.get("revoked")) && prior.get("name").and_then(|v| v.as_str()) != Some(name) {
            return Err(Refusal::new("signer_exists", format!("{} is the registered signer — revoke it, or register again under its name", signer_name(prior))));
        }
    }
    let entry = obj(vec![("name".into(), Value::Str(s(name))), ("pubkey".into(), Value::Str(pubkey.to_lowercase())), ("registered_at".into(), Value::Str(now())), ("revoked".into(), Value::Null)]);
    set_top(&mut reg, "signer", entry.clone());
    save_registry(dir, &reg)?;
    Ok(entry)
}

/// Révoque le signataire inscrit · revokes the registered signer.
pub fn revoke_signer(dir: &Path, name: &str, reason: &str) -> R<Value> {
    let mut reg = load_registry(dir)?;
    let prior = reg.get("signer").cloned().unwrap_or(Value::Null);
    let registered = prior.as_obj().is_some() && prior.get("name").and_then(|v| v.as_str()) == Some(name) && !truthy(prior.get("revoked"));
    if !registered {
        return Err(Refusal::new("unknown_signer", format!("{} is not the registered signer", name)));
    }
    let mut entry = prior;
    if let Value::Obj(pairs) = &mut entry {
        set(pairs, "revoked", obj(vec![("at".into(), Value::Str(now())), ("reason".into(), Value::Str(s(reason)))]));
    }
    set_top(&mut reg, "signer", entry.clone());
    save_registry(dir, &reg)?;
    Ok(entry)
}

/// Ce que le signataire distinct signe : le schéma, l'identifiant, l'agent, son numéro · what the distinct signer signs: the
/// schema, the identifier, the agent, its number.
pub fn countersign_message(pid: &str, agent: &str, pseq: i64) -> Vec<u8> {
    format!("{}|{}|{}|{}", COUNTSIGN_SCHEMA, pid, agent, pseq).into_bytes()
}

fn countersign_path(dir: &Path, pid: &str) -> PathBuf {
    dir.join(PENDING).join(format!("{}{}", pid, COUNTSIGN))
}

/// Le signataire distinct contresigne de SA clé : le fichier entre en file, 0600, création exclusive — hors du serveur · the
/// distinct signer countersigns with ITS key: the file enters the queue, 0600, exclusive creation — outside the server.
pub fn countersign(dir: &Path, key: &[u8; 32], pid: &str, signer_key: &[u8; 32]) -> R<Value> {
    let reg = load_registry(dir)?;
    let signer = signer_of(&reg).ok_or_else(|| Refusal::new("no_signer", "no signer is registered — 'triade proposals register-signer NOM --pubkey …'"))?;
    let (_, p) = read_proposal(dir, pid, key)?;
    if hex::encode(ed25519_publickey(signer_key)) != signer.get("pubkey").and_then(|v| v.as_str()).unwrap_or("") {
        return Err(Refusal::new("bad_signer_key", format!("this key is not the registered key of signer {}", signer_name(&signer))));
    }
    let agent = p.get("agent").cloned().unwrap_or(Value::Null);
    let pseq = p.get("seq").and_then(|v| v.as_int()).unwrap_or(0);
    let sig = hex::encode(ed25519_sign(signer_key, &countersign_message(pid, agent.as_str().unwrap_or(""), pseq)));
    let line = obj(vec![
        ("schema".into(), Value::Str(s(COUNTSIGN_SCHEMA))), ("id".into(), Value::Str(s(pid))), ("agent".into(), agent), ("pseq".into(), Value::Int(pseq)), ("sig".into(), Value::Str(sig)),
    ]);
    let path = countersign_path(dir, pid);
    match create_exclusive(&path, 0o600) {
        Ok(mut fd) => {
            fd.write_all((canonical_json(&line) + "\n").as_bytes()).map_err(|e| io_refusal(&path, &e))?;
            fd.sync_all().map_err(|e| io_refusal(&path, &e))?;
            if let Some(parent) = path.parent() {
                fsync_dir(&crate::write::abspath(parent));
            }
        }
        Err(e) if e.kind() == ErrorKind::AlreadyExists => return Err(Refusal::new("countersign_exists", format!("{} is already countersigned", pid))),
        Err(e) => return Err(io_refusal(&path, &e)),
    }
    Ok(line)
}

/// La contresignature du signataire distinct, vérifiée à SA clé inscrite — absente ou fausse, nommée · the distinct signer's
/// countersignature, verified at ITS registered key — absent or false, named. Rend `{"signer", "csig"}` · returns `{"signer", "csig"}`.
pub fn read_countersign(dir: &Path, pid: &str, reg: &Value, agent: &str, pseq: i64) -> R<Value> {
    let none = || obj(vec![("signer".into(), Value::Null), ("csig".into(), Value::Null)]);
    let Some(signer) = signer_of(reg) else { return Ok(none()) };
    let name = signer_name(&signer);
    let path = countersign_path(dir, pid);
    let raw = std::fs::read(&path).map_err(|_| {
        Refusal::new("countersigner_missing", format!("a signer is registered ({}): {} awaits its countersignature — 'triade proposals countersign {} --key …'", name, pid, pid))
    })?;
    let bad = |why: String| Refusal::new("countersigner_bad", why);
    let text = std::string::String::from_utf8(raw).map_err(|_| bad(format!("{} is not JSON: not UTF-8", path.display())))?;
    let line = parse_json(&text).map_err(|e| bad(format!("{} is not JSON: {}", path.display(), e)))?;
    let shaped = line.as_obj().map(|pairs| pairs.len() == 5 && ["schema", "id", "agent", "pseq", "sig"].iter().all(|k| pairs.iter().any(|(kk, _)| kk == k))).unwrap_or(false);
    let sig_hex = line.get("sig").and_then(|v| v.as_str()).unwrap_or("");
    if !shaped || line.get("schema").and_then(|v| v.as_str()) != Some(COUNTSIGN_SCHEMA) || !hex_ok(sig_hex, 128) {
        return Err(bad(format!("{} does not hold a {} countersignature", path.display(), COUNTSIGN_SCHEMA)));
    }
    let binds = line.get("id").and_then(|v| v.as_str()) == Some(pid) && line.get("agent").and_then(|v| v.as_str()) == Some(agent) && line.get("pseq").and_then(|v| v.as_int()) == Some(pseq);
    let mut public = [0u8; 32];
    public.copy_from_slice(&decode_hex(signer.get("pubkey").and_then(|v| v.as_str()).unwrap_or(""))?);
    let raw_sig = decode_hex(sig_hex)?;
    let mut sig = [0u8; 64];
    sig.copy_from_slice(&raw_sig);
    let line_agent = line.get("agent").and_then(|v| v.as_str()).unwrap_or("");
    let line_pseq = line.get("pseq").and_then(|v| v.as_int()).unwrap_or(0);
    if !binds || !ed25519_verify(&public, &countersign_message(pid, line_agent, line_pseq), &sig) {
        return Err(bad(format!("the countersignature does not verify at signer {}'s registered key, or binds another proposal", name)));
    }
    Ok(obj(vec![("signer".into(), Value::Str(name)), ("csig".into(), Value::Str(sig_hex.to_string()))]))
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

/// Le porteur contresigne : l'entrée proposée entre au journal PUIS l'acte qui la lie à son auteur · the holder countersigns:
/// the proposed entry enters the journal, THEN the act binding it to its author.
pub fn accept(j: &mut crate::write::Journal, dir: &Path, pid: &str, key: &[u8; 32]) -> R<Value> {
    if let Some(prior) = judged_leftover(j, dir, pid)? {
        return Ok(prior);
    }
    let (path, p) = read_proposal(dir, pid, key)?;
    let reg = load_registry(dir)?;
    let v = review(&p, &reg);
    if v.get("valid") != Some(&Value::Bool(true)) {
        return Err(Refusal::new("refused", format!("{}: 'triade proposals reject {} --reason …' records the refusal", v.get("why").and_then(|x| x.as_str()).unwrap_or(""), pid)));
    }
    // un signataire distinct inscrit : sa contresignature se lit et se vérifie AVANT toute écriture au journal · a registered
    // distinct signer: its countersignature is read and verified BEFORE any writing to the journal
    let cs = read_countersign(dir, pid, &reg, p.get("agent").and_then(|x| x.as_str()).unwrap_or(""), p.get("seq").and_then(|x| x.as_int()).unwrap_or(0))?;
    let signer = cs.get("signer").and_then(|x| x.as_str()).map(s);
    let type_ = p.get("type").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let stream = p.get("stream").and_then(|v| v.as_str()).unwrap_or("system").to_string();
    let entry = j.append(&type_, p.get("payload").cloned().unwrap_or(Value::Null), &stream, None).map_err(|e| Refusal::new("io_error", e))?;
    let mut act_pairs = vec![
        ("id".to_string(), Value::Str(s(pid))), ("agent".to_string(), p.get("agent").cloned().unwrap_or(Value::Null)), ("pseq".to_string(), p.get("seq").cloned().unwrap_or(Value::Null)),
        ("nonce".to_string(), p.get("nonce").cloned().unwrap_or(Value::Null)), ("sig".to_string(), p.get("sig").cloned().unwrap_or(Value::Null)),
        ("entry_seq".to_string(), entry.get("seq").cloned().unwrap_or(Value::Null)), ("type".to_string(), p.get("type").cloned().unwrap_or(Value::Null)),
        ("stream".to_string(), p.get("stream").cloned().unwrap_or(Value::Null)),
    ];
    if let Some(name) = &signer {
        act_pairs.push(("signer".to_string(), Value::Str(name.clone())));
        act_pairs.push(("csig".to_string(), cs.get("csig").cloned().unwrap_or(Value::Null)));
    }
    let act = j.append(ACT_COUNTERSIGNED, Value::Obj(act_pairs), STREAM, None).map_err(|e| Refusal::new("io_error", e))?;
    let _ = std::fs::rename(&path, dir.join(DONE).join(format!("{}.json", pid)));
    let cpath = countersign_path(dir, pid);
    if cpath.exists() {
        let _ = std::fs::rename(&cpath, dir.join(DONE).join(format!("{}{}", pid, COUNTSIGN)));   // la contresignature suit sa proposition vers les jugés · the countersignature follows its proposal to the judged ones
    }
    let mut out = vec![
        ("id".to_string(), Value::Str(s(pid))), ("status".to_string(), Value::Str(s("accepted"))), ("entry_seq".to_string(), entry.get("seq").cloned().unwrap_or(Value::Null)),
        ("act_seq".to_string(), act.get("seq").cloned().unwrap_or(Value::Null)), ("type".to_string(), Value::Str(type_)), ("stream".to_string(), Value::Str(stream)),
        ("agent".to_string(), p.get("agent").cloned().unwrap_or(Value::Null)),
    ];
    if let Some(name) = &signer {
        out.push(("signer".to_string(), Value::Str(name.clone())));
    }
    Ok(Value::Obj(out))
}

/// Le porteur refuse : l'acte entre au journal, la proposition s'archive · the holder refuses: the act enters the journal, the proposal is archived.
pub fn reject(j: &mut crate::write::Journal, dir: &Path, pid: &str, reason: &str, key: &[u8; 32]) -> R<Value> {
    if reason.is_empty() || reason.chars().count() > 512 {
        return Err(Refusal::new("bad_reason", "a rejection reason is 1..512 characters"));
    }
    if let Some(prior) = judged_leftover(j, dir, pid)? {
        return Ok(prior);
    }
    let (path, p) = read_proposal(dir, pid, key)?;
    let act = j.append(ACT_REJECTED, obj(vec![
        ("id".into(), Value::Str(s(pid))), ("agent".into(), p.get("agent").cloned().unwrap_or(Value::Null)), ("pseq".into(), p.get("seq").cloned().unwrap_or(Value::Null)),
        ("nonce".into(), p.get("nonce").cloned().unwrap_or(Value::Null)), ("sig".into(), p.get("sig").cloned().unwrap_or(Value::Null)), ("reason".into(), Value::Str(s(reason)))]), STREAM, None)
        .map_err(|e| Refusal::new("io_error", e))?;
    let _ = std::fs::rename(&path, dir.join(DONE).join(format!("{}.json", pid)));
    let cpath = countersign_path(dir, pid);
    if cpath.exists() {
        let _ = std::fs::rename(&cpath, dir.join(DONE).join(format!("{}{}", pid, COUNTSIGN)));   // la contresignature suit sa proposition vers les jugés · the countersignature follows its proposal to the judged ones
    }
    Ok(obj(vec![("id".into(), Value::Str(s(pid))), ("status".into(), Value::Str(s("rejected"))), ("act_seq".into(), act.get("seq").cloned().unwrap_or(Value::Null)),
                ("agent".into(), p.get("agent").cloned().unwrap_or(Value::Null))]))
}

/// La file telle que le porteur la relit · the queue as the holder re-reads it.
pub fn list_pending(dir: &Path, key: &[u8; 32]) -> R<Vec<Value>> {
    let reg = load_registry(dir)?;
    let has_signer = signer_of(&reg).is_some();
    let q = Queue::new(dir, key, SESSION_QUOTA)?;
    let mut out = Vec::new();
    let mut names: Vec<String> = Vec::new();
    if let Ok(entries) = read_dir(dir.join(PENDING)) {
        for name in entries.flatten() {
            names.push(name.file_name().to_string_lossy().to_string());
        }
    }
    names.sort();
    for name in names {
        if !name.ends_with(".json") {
            continue;                                     // la contresignature d'un signataire se dit à sa proposition · a signer's countersignature is told at its proposal
        }
        let path = dir.join(PENDING).join(&name);
        let item = match q.read_queue_file(&path) {
            Err(e) => obj(vec![("file".into(), Value::Str(name.clone())), ("valid".into(), Value::Bool(false)), ("why".into(), Value::Str(format!("unreadable: {}", e.sentence())))]),
            Ok(p) => {
                let v = if p.as_obj().is_some() { review(&p, &reg) } else { obj(vec![("valid".into(), Value::Bool(false)), ("why".into(), Value::Str(s("bad_schema: not an object")))]) };
                let Value::Obj(mut pairs) = v else { unreachable!("review rend un objet · review returns an object") };
                pairs.retain(|(k, _)| k != "payload");
                // l'identifiant de la proposition, ou celui que son nom annonce · the proposal's identifier, or the one its name announces
                let pid = match pairs.iter().find(|(k, _)| k == "id") { Some((_, v)) => v.clone(), None => Value::Str(name[..name.len() - 5].to_string()) };
                set(&mut pairs, "id", pid.clone());
                let countersigned = if has_signer { Value::Bool(countersign_path(dir, pid.as_str().unwrap_or("")).exists()) } else { Value::Null };
                pairs.push(("countersigned".into(), countersigned));
                pairs.push(("file".into(), Value::Str(name.clone())));
                Value::Obj(pairs)
            }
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
pub fn collect(j: &mut crate::write::Journal, dir: &Path, key: &[u8; 32]) -> R<Value> {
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
    match Queue::new(dir, key, SESSION_QUOTA)?.locked(|st| {
        let mut agents = agents_of(st);
        for a in agents.values_mut() {
            a.window.retain(|(t, _)| now_secs - t < HOUR);
        }
        set_agents(st, agents);
        Ok(())
    }) {
        Ok(()) => {}
        Err(e) if e.reason == "state_unreadable" => { repair_state(dir, key)?; }
        Err(e) => return Err(e),
    }
    Ok(obj(vec![("calls".into(), Value::Int(calls.len() as i64)), ("acts".into(), Value::Int(acts))]))
}

/// L'état renaît de la file même · the state is reborn from the queue itself.
pub fn repair_state(dir: &Path, key: &[u8; 32]) -> R<Value> {
    let mut q = Queue::new(dir, key, SESSION_QUOTA)?;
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

// ------------------------------------------------------------------------------------------ la purge — geste du porteur
/// Les jours d'un mois · the days of a month.
fn days_in_month(y: i64, m: u32) -> u32 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ => {
            let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
            if leap { 29 } else { 28 }
        }
    }
}

/// Les jours depuis l'époque UNIX (algorithme de Howard Hinnant, inverse du calendrier civil) · the days since the UNIX epoch
/// (Howard Hinnant's algorithm, the inverse of the civil calendar).
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;                                  // [0, 399]
    let mp = if m > 2 { m - 3 } else { m + 9 };               // [0, 11]
    let doy = (153 * mp as i64 + 2) / 5 + d as i64 - 1;       // [0, 365]
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;          // [0, 146096]
    era * 146097 + doe - 719_468
}

/// L'horodatage ISO 8601 d'un acte en secondes entières (une date sans fuseau se lit UTC, un décalage se pose comme UTC comme à
/// la référence) ; illisible, `None` · an act's ISO 8601 timestamp in whole seconds (a date without a zone reads UTC, an offset is
/// taken as UTC as the reference does); unreadable, `None`.
fn iso_epoch(text: &str) -> Option<i64> {
    let s = text.trim();
    let s = s.strip_suffix('Z').map(|x| format!("{}+00:00", x)).unwrap_or_else(|| s.to_string());
    let (date, rest) = s.split_once('T').or_else(|| s.split_once(' '))?;
    let time = match rest.find(['+', '-']) { Some(i) => &rest[..i], None => rest };   // le décalage se pose : l'heure se lit UTC · the offset is dropped: the clock reads UTC
    let mut dp = date.splitn(3, '-');
    let y: i64 = dp.next()?.parse().ok()?;
    let m: u32 = dp.next()?.parse().ok()?;
    let d: u32 = dp.next()?.parse().ok()?;
    if !(1..=9999).contains(&y) || !(1..=12).contains(&m) || d < 1 || d > days_in_month(y, m) {
        return None;
    }
    let mut tp = time.splitn(3, ':');
    let h: i64 = tp.next()?.parse().ok()?;
    let mi: i64 = tp.next()?.parse().ok()?;
    let sec_text = tp.next()?;
    let (sec_text, frac) = sec_text.split_once('.').unwrap_or((sec_text, ""));
    let sec: i64 = sec_text.parse().ok()?;
    if h > 23 || mi > 59 || sec > 59 || !frac.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(days_from_civil(y, m, d) * 86_400 + h * 3600 + mi * 60 + sec)
}

/// L'horodatage d'une entrée du journal en secondes entières ; illisible, `None` · a journal entry's timestamp in whole seconds;
/// unreadable, `None`.
fn act_epoch(ts: Option<&Value>) -> Option<i64> {
    match ts {
        Some(Value::Int(n)) => Some(*n),
        Some(Value::Str(s)) => iso_epoch(s),
        _ => None,
    }
}

/// Les identifiants jugés au journal et l'horodatage de leur acte, lus en une passe · the identifiers judged at the journal and
/// their act's timestamp, read in one pass.
pub fn judged_acts(j: &mut crate::write::Journal) -> R<BTreeMap<String, Option<i64>>> {
    let mut out: BTreeMap<String, Option<i64>> = BTreeMap::new();
    for e in j.entries().map_err(|e| Refusal::new("io_error", e))? {
        if !matches!(e.get("type").and_then(|v| v.as_str()), Some(ACT_COUNTERSIGNED | ACT_REJECTED)) {
            continue;
        }
        let Some(pid) = e.get("payload").and_then(|p| p.get("id")).and_then(|v| v.as_str()) else { continue };
        if !out.contains_key(pid) {
            out.insert(pid.to_string(), act_epoch(e.get("ts")));
        }
    }
    Ok(out)
}

/// Le porteur purge les jugés : seules les propositions JUGÉES au journal s'effacent, réécrites d'octets aléatoires avant de
/// disparaître (destruction à la mesure du système de fichiers, dite telle) ; une proposition jugée sans acte au journal reste,
/// nommée · the holder purges the judged: only proposals JUDGED at the journal vanish, rewritten with random bytes before they
/// leave (a destruction worth the file system's, said so); a judged file with no act at the journal stays, named.
pub fn purge(j: &mut crate::write::Journal, dir: &Path, key: &[u8; 32], older_than: Option<i64>, dry_run: bool) -> R<Value> {
    if older_than.map(|n| n < 0).unwrap_or(false) {
        return Err(Refusal::new("bad_older_than", "--older-than is a number of seconds, 0 or more"));
    }
    let q = Queue::new(dir, key, SESSION_QUOTA)?;
    let judged = judged_acts(j)?;
    let (mut purged, mut bytes, mut kept_unjudged, mut undecryptable): (i64, u64, i64, i64) = (0, 0, 0, 0);
    let mut ids: Vec<Value> = Vec::new();
    let d = dir.join(DONE);
    let mut names: Vec<String> = Vec::new();
    if d.is_dir() {
        for entry in read_dir(&d).map_err(|e| io_refusal(&d, &e))?.flatten() {
            names.push(entry.file_name().to_string_lossy().to_string());
        }
        names.sort();
    }
    for name in names {
        if !name.ends_with(".json") {
            continue;
        }
        let path = d.join(&name);
        let pid = &name[..name.len() - 5];
        let Ok(st) = std::fs::metadata(&path) else { continue };
        let Ok(p) = q.read_queue_file(&path) else {
            undecryptable += 1;                           // un fichier qui ne s'ouvre pas ne s'efface pas : le porteur le voit · a file that does not open does not vanish: the holder sees it
            continue;
        };
        if !id_ok(pid) || proposal_id(&p).map(|id| id != pid).unwrap_or(true) {
            undecryptable += 1;
            continue;
        }
        let at = judged.get(pid).copied().flatten();
        // non jugée au journal, ou jugée trop récemment pour l'âge demandé (un acte sans horodatage vaut récent) · not judged at
        // the journal, or judged too recently for the asked age (an act without a timestamp reads as recent)
        let too_recent = match (older_than, at) { (Some(n), Some(at)) => epoch() - at < n, (Some(_), None) => true, (None, _) => false };
        if !judged.contains_key(pid) || too_recent {
            kept_unjudged += 1;
            continue;
        }
        purged += 1;
        bytes += st.len();
        if ids.len() < COLLECT_CHUNK {
            ids.push(Value::Str(s(pid)));
        }
        if dry_run {
            continue;
        }
        // réécriture aléatoire de la même longueur, synchronisée, puis retrait · random rewriting of the same length, synchronised, then removal
        let mut fd = OpenOptions::new().write(true).open(&path).map_err(|e| io_refusal(&path, &e))?;
        fd.write_all(&random_bytes(st.len() as usize).map_err(|e| Refusal::new("io_error", e))?).map_err(|e| io_refusal(&path, &e))?;
        fd.sync_all().map_err(|e| io_refusal(&path, &e))?;
        drop(fd);
        std::fs::remove_file(&path).map_err(|e| io_refusal(&path, &e))?;
        let cpath = d.join(format!("{}{}", pid, COUNTSIGN));
        if cpath.exists() {
            std::fs::remove_file(&cpath).map_err(|e| io_refusal(&cpath, &e))?;
        }
    }
    let mut out = vec![
        ("purged".to_string(), Value::Int(purged)),
        ("bytes".to_string(), Value::Int(bytes as i64)),
        ("kept_unjudged".to_string(), Value::Int(kept_unjudged)),
        ("undecryptable".to_string(), Value::Int(undecryptable)),
        ("ids".to_string(), Value::Arr(ids.clone())),
        ("dry_run".to_string(), Value::Bool(dry_run)),
    ];
    if purged > 0 && !dry_run {
        fsync_dir(&d);
        let a = j.append(ACT_PURGED, obj(vec![
            ("count".into(), Value::Int(purged)), ("bytes".into(), Value::Int(bytes as i64)), ("ids".into(), Value::Arr(ids)),
            ("older_than".into(), older_than.map(Value::Int).unwrap_or(Value::Null))]), STREAM, None).map_err(|e| Refusal::new("io_error", e))?;
        out.push(("act_seq".to_string(), a.get("seq").cloned().unwrap_or(Value::Null)));
    }
    Ok(Value::Obj(out))
}

// ------------------------------------------------------------------------------------------ les témoins d'équivocation — geste du porteur, lecture du tiers
/// Ce que la clef du journal signe : le schéma et le condensat · what the journal's key signs: the schema and the digest.
pub fn witness_message(digest: &str) -> Vec<u8> {
    format!("{}|{}", WITNESS_SCHEMA, digest).into_bytes()
}

fn witness_entry(pl: Option<&Value>) -> Value {
    let text = |k: &str| pl.and_then(|p| p.get(k)).cloned().filter(|v| matches!(v, Value::Str(_) | Value::Int(_))).unwrap_or(Value::Null);
    obj(vec![("agent".into(), text("agent")), ("pseq".into(), text("pseq")), ("id".into(), text("id")), ("sig".into(), text("sig"))])
}

/// L'ordre des témoins : (agent, numéro, identifiant) · the witnesses' order: (agent, number, identifier).
fn witness_key(x: &Value) -> (String, i64, String) {
    let t = |k: &str| x.get(k).and_then(|v| v.as_str()).map(s).unwrap_or_default();
    (t("agent"), x.get("pseq").and_then(|v| v.as_int()).unwrap_or(0), t("id"))
}

/// Le manifeste des témoins : chaque acte de contresignature du journal, par (agent, séquence) — identifiant et signature de
/// l'agent — scellé par un condensat, signé par la clef du journal · the witnesses' manifest: every countersignature act of the
/// journal, by (agent, sequence) — the agent's identifier and signature — sealed by a digest, signed by the journal's key.
pub fn witness_manifest(j: &mut crate::write::Journal, first_seq: Option<i64>) -> R<Value> {
    let mut entries: Vec<Value> = Vec::new();
    let mut first = Value::Null;
    let mut last = Value::Null;
    for e in j.entries().map_err(|e| Refusal::new("io_error", e))? {
        let seq = e.get("seq").cloned().unwrap_or(Value::Null);
        if first == Value::Null {
            first = seq.clone();
        }
        last = seq.clone();
        if e.get("type").and_then(|v| v.as_str()) != Some(ACT_COUNTERSIGNED) {
            continue;
        }
        if let Some(fs) = first_seq {
            if seq.as_int().unwrap_or(0) < fs {
                continue;
            }
        }
        entries.push(witness_entry(e.get("payload")));
    }
    entries.sort_by(|a, b| witness_key(a).cmp(&witness_key(b)));
    let digest = hex::encode(sha256(canonical_json(&Value::Arr(entries.clone())).as_bytes()));
    let pubkey = j.public_key().map_err(|e| Refusal::new("io_error", e))?.map(|p| Value::Str(hex::encode(p))).unwrap_or(Value::Null);
    let mut m = obj(vec![
        ("schema".into(), Value::Str(s(WITNESS_SCHEMA))), ("pubkey".into(), pubkey), ("first_seq".into(), first), ("last_seq".into(), last),
        ("count".into(), Value::Int(entries.len() as i64)), ("digest".into(), Value::Str(digest.clone())), ("entries".into(), Value::Arr(entries)),
    ]);
    let seed = j.signing_seed().map_err(|e| Refusal::new("io_error", e))?
        .ok_or_else(|| Refusal::new("unsigned_journal", "the journal holds no signing key: a witnesses' manifest is signed by the journal's key"))?;
    if let Value::Obj(pairs) = &mut m {
        pairs.push(("sig".into(), Value::Str(hex::encode(ed25519_sign(&seed, &witness_message(&digest))))));
    }
    Ok(m)
}

/// Le porteur exporte le manifeste des témoins — un acte entre au journal · the holder exports the witnesses' manifest — an act
/// enters the journal.
pub fn export_witnesses(j: &mut crate::write::Journal, out: Option<&Path>) -> R<Value> {
    let m = witness_manifest(j, None)?;
    if let Some(out) = out {
        let abs = crate::write::abspath(out);
        if let Some(parent) = abs.parent() {
            dir_0700(parent)?;
        }
        std::fs::write(out, format!("{}\n", canonical_json(&m))).map_err(|e| io_refusal(out, &e))?;
    }
    let field = |k: &str| m.get(k).cloned().unwrap_or(Value::Null);
    let a = j.append(ACT_WITNESSES, obj(vec![("count".into(), field("count")), ("first_seq".into(), field("first_seq")), ("last_seq".into(), field("last_seq")), ("digest".into(), field("digest"))]), STREAM, None)
        .map_err(|e| Refusal::new("io_error", e))?;
    Ok(obj(vec![
        ("act_seq".into(), a.get("seq").cloned().unwrap_or(Value::Null)), ("count".into(), field("count")), ("digest".into(), field("digest")),
        ("out".into(), out.map(|p| Value::Str(p.display().to_string())).unwrap_or(Value::Null)),
        ("manifest".into(), if out.is_some() { Value::Null } else { m }),
    ]))
}

/// Un tiers lit deux manifestes : chaque signature se vérifie à la clef publiée du manifeste (et à la clef attendue, quand le
/// tiers l'épingle) ; un même (agent, séquence) qui dit deux identifiants différents est une ÉQUIVOCATION, les deux signatures à
/// l'appui · a third party reads two manifests: every signature verifies at the manifest's published key (and at the expected
/// key, when the third party pins it); one (agent, sequence) telling two different identifiers is an EQUIVOCATION, both
/// signatures in support.
pub fn check_witnesses(a_path: &Path, b_path: &Path, expect_a: Option<&str>, expect_b: Option<&str>) -> R<Value> {
    let mut equivocations: Vec<Value> = Vec::new();
    let mut shared = 0i64;
    let mut manifests: Vec<Value> = Vec::new();
    let mut seen: BTreeMap<String, [Option<(String, String)>; 2]> = BTreeMap::new();
    for (label, path, expect) in [(0usize, a_path, expect_a), (1usize, b_path, expect_b)] {
        let raw = std::fs::read(path).map_err(|e| Refusal::new("bad_witnesses", format!("{}: {}", path.display(), strerror(&e))))?;
        let text = String::from_utf8(raw).map_err(|_| Refusal::new("bad_witnesses", format!("{}: not UTF-8", path.display())))?;
        let m = parse_json(&text).map_err(|e| Refusal::new("bad_witnesses", format!("{}: {}", path.display(), e)))?;
        let shaped = m.as_obj().map(|pairs| pairs.len() == 8 && ["schema", "pubkey", "first_seq", "last_seq", "count", "digest", "entries", "sig"].iter().all(|k| pairs.iter().any(|(kk, _)| kk == k))).unwrap_or(false);
        let pubkey = m.get("pubkey").and_then(|v| v.as_str()).unwrap_or("");
        let sig_hex = m.get("sig").and_then(|v| v.as_str()).unwrap_or("");
        if !shaped || m.get("schema").and_then(|v| v.as_str()) != Some(WITNESS_SCHEMA) || !hex_ok(pubkey, 64) || !matches!(m.get("entries"), Some(Value::Arr(_))) || !hex_ok(sig_hex, 128) {
            return Err(Refusal::new("bad_witnesses", format!("{} is not a {} manifest", path.display(), WITNESS_SCHEMA)));
        }
        if let Some(expect) = expect.filter(|e| !e.is_empty()) {
            if pubkey != expect.to_lowercase() {
                return Err(Refusal::new("unexpected_witness_key", format!("{} is signed by {}, not by the expected {}", path.display(), pubkey, expect.to_lowercase())));
            }
        }
        let entries = match m.get("entries") { Some(Value::Arr(a)) => a, _ => unreachable!("vérifié ci-dessus · checked above") };
        for x in entries {
            let entry_ok = x.as_obj().map(|pairs| pairs.len() == 4 && ["agent", "pseq", "id", "sig"].iter().all(|k| pairs.iter().any(|(kk, _)| kk == k))).unwrap_or(false)
                && matches!(x.get("agent").and_then(|v| v.as_str()), Some(a) if agent_id_ok(a))
                && matches!(x.get("pseq"), Some(Value::Int(_)))
                && matches!(x.get("id").and_then(|v| v.as_str()), Some(i) if id_ok(i))
                && matches!(x.get("sig").and_then(|v| v.as_str()), Some(s) if hex_ok(s, 128));
            if !entry_ok {
                return Err(Refusal::new("bad_witnesses", format!("{} holds a malformed entry", path.display())));
            }
        }
        let digest = hex::encode(sha256(canonical_json(m.get("entries").unwrap()).as_bytes()));
        let mut public = [0u8; 32];
        public.copy_from_slice(&decode_hex(pubkey)?);
        let raw_sig = decode_hex(sig_hex)?;
        let mut sig = [0u8; 64];
        sig.copy_from_slice(&raw_sig);
        let verified = ed25519_verify(&public, &witness_message(m.get("digest").and_then(|v| v.as_str()).unwrap_or("")), &sig);
        if digest != m.get("digest").and_then(|v| v.as_str()).unwrap_or("") || m.get("count").and_then(|v| v.as_int()) != Some(entries.len() as i64) || !verified {
            return Err(Refusal::new("bad_witness_signature", format!("{}: the manifest's digest or signature does not verify", path.display())));
        }
        manifests.push(obj(vec![("path".into(), Value::Str(path.display().to_string())), ("pubkey".into(), Value::Str(s(pubkey))), ("count".into(), m.get("count").cloned().unwrap_or(Value::Null)), ("digest".into(), m.get("digest").cloned().unwrap_or(Value::Null))]));
        for x in entries {
            let key = format!("{}|{}", x.get("agent").and_then(|v| v.as_str()).unwrap_or(""), x.get("pseq").and_then(|v| v.as_int()).unwrap_or(0));
            let slot = seen.entry(key).or_default();
            slot[label] = Some((x.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string(), x.get("sig").and_then(|v| v.as_str()).unwrap_or("").to_string()));
        }
    }
    let mut agents: BTreeSet<String> = BTreeSet::new();
    for (k, d) in &seen {
        let (agent, pseq) = k.rsplit_once('|').unwrap_or((k.as_str(), "0"));
        agents.insert(agent.to_string());
        if let (Some(a), Some(b)) = (&d[0], &d[1]) {
            shared += 1;
            if a.0 != b.0 {
                equivocations.push(obj(vec![
                    ("agent".into(), Value::Str(s(agent))), ("pseq".into(), Value::Int(pseq.parse().unwrap_or(0))),
                    ("ids".into(), Value::Arr(vec![Value::Str(a.0.clone()), Value::Str(b.0.clone())])), ("sigs".into(), Value::Arr(vec![Value::Str(a.1.clone()), Value::Str(b.1.clone())])),
                ]));
            }
        }
    }
    Ok(obj(vec![
        ("equivocations".into(), Value::Arr(equivocations.clone())), ("shared".into(), Value::Int(shared)), ("agents".into(), Value::Arr(agents.iter().map(|a| Value::Str(a.clone())).collect())),
        ("manifests".into(), Value::Arr(manifests)), ("equivocal".into(), Value::Bool(!equivocations.is_empty())),
    ]))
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
/// `triade-rs proposals register|revoke|list|accept|reject|collect|register-signer|revoke-signer|countersign|purge|witnesses|check-witnesses
/// [--home DIR] [--dir DIR] [--agent ID] [--pubkey HEX] [--types a,b] [--streams a,b] [--per-hour N] [--bytes-per-hour N] [--max-payload N]
/// [--replace] [--id ID…] [--reason TEXT] [--key FICHIER] [--older-than N] [--dry-run] [--out F] [--expect-pubkey-a HEX] [--expect-pubkey-b HEX]` —
/// puis `triade-rs propose keygen|sign …`. `register` fonde la clef de la file puis scelle une file en clair ; tout autre geste la lit
/// au coffre · then `triade-rs propose keygen|sign …`. `register` founds the queue key then seals a clear queue; every other gesture
/// reads it at the vault.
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
            if ["--replace", "--dry-run"].contains(&name.as_str()) {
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
    let int_opt = |k: &str| -> Result<Option<i64>, String> {
        match get(k) { None => Ok(None), Some(v) => v.parse::<i64>().map(Some).map_err(|_| format!("{} demande un entier · {} needs an integer", k, k)) }
    };
    // tout autre geste du porteur que `register` lit la file à sa clef, au coffre · every holder's gesture but `register` reads the queue at its key, at the vault
    let queue_key = |home: &Path| -> Result<[u8; 32], String> { read_queue_key_file(&queue_key_path(home)).map_err(|e| e.sentence()) };
    let positional = |k: &str, what: &str| -> Result<String, String> { ids.first().cloned().or_else(|| get(k).map(s)).ok_or_else(|| format!("{} est exigé · {} is required", what, what)) };
    let say = crate::write::say;
    let emit = crate::write::emit;
    let ok = std::process::ExitCode::SUCCESS;
    match (cmd, sub.as_deref()) {
        ("proposals", Some("check-witnesses")) => {
            // un tiers n'a domicile ni secret : deux manifestes et des clefs publiques suffisent · a third party has no home and no secret: two manifests and public keys suffice
            if ids.len() < 2 {
                return Err("check-witnesses nomme deux manifestes · check-witnesses names two manifests".into());
            }
            let r = check_witnesses(Path::new(&ids[0]), Path::new(&ids[1]), get("--expect-pubkey-a"), get("--expect-pubkey-b")).map_err(|e| e.sentence())?;
            let n = r.get("equivocations").and_then(|v| match v { Value::Arr(a) => Some(a.len()), _ => None }).unwrap_or(0);
            if r.get("equivocal") == Some(&Value::Bool(true)) {
                say(&format!("ÉQUIVOCATION : {} (agent, séquence) disent deux identifiants différents · EQUIVOCATION: {} (agent, sequence) tell two different identifiers", n, n));
            } else {
                say(&format!("Deux manifestes, {} (agent, séquence) partagés, aucune équivocation · Two manifests, {} shared (agent, sequence), no equivocation", r.get("shared").and_then(|v| v.as_int()).unwrap_or(0), r.get("shared").and_then(|v| v.as_int()).unwrap_or(0)));
            }
            emit(&r);
            Ok(if r.get("equivocal") == Some(&Value::Bool(true)) { std::process::ExitCode::from(3) } else { ok })
        }
        ("proposals", Some("register")) => {
            let home = PathBuf::from(need("--home")?);
            let dir = dir_of(&home);
            let agent = need("--agent")?;
            // le geste du porteur fonde la file ET sa clef ; une file en clair de la première tranche se scelle sur place · the
            // holder's gesture founds the queue AND its key; a clear queue of the first tranche is sealed in place
            let key = found_queue_key(&home).map_err(|e| e.sentence())?;
            let e = register(&dir, agent, need("--pubkey")?, get("--types"), get("--streams"), int_or("--per-hour", QUOTA_ENTRIES_PER_HOUR)?, int_or("--bytes-per-hour", QUOTA_BYTES_PER_HOUR)?, int_or("--max-payload", QUOTA_MAX_PAYLOAD)?, flags.contains(&"--replace".to_string())).map_err(|e| e.sentence())?;
            let sealed = encrypt_clear_queue(&dir, &key).map_err(|e| e.sentence())?;
            let mut act_value = obj(vec![("agent".into(), Value::Str(s(agent)))]);
            merge(&mut act_value, &e);
            let mut j = crate::write::Journal::open(&home).map_err(|e| e.to_string())?;
            j.lock()?;
            let act = j.append(ACT_REGISTERED, act_value, STREAM, None)?;
            let enc_act = if sealed > 0 { Some(j.append(ACT_QUEUE_ENCRYPTED, obj(vec![("count".into(), Value::Int(sealed as i64))]), STREAM, None)?) } else { None };
            j.unlock();
            say(&format!("clef de la file posée au coffre ({}), 0600 — les fichiers de la file sont scellés à cette clef · queue key laid at the vault ({}), 0600 — the queue's files are sealed at this key", queue_key_path(&home).display(), queue_key_path(&home).display()));
            if let Some(enc) = &enc_act {
                say(&format!("{} fichier(s) en clair de la première tranche scellé(s) sur place, acte {} · {} clear file(s) of the first tranche sealed in place, acte {}", sealed, enc.get("seq").and_then(|v| v.as_int()).unwrap_or(0), sealed, enc.get("seq").and_then(|v| v.as_int()).unwrap_or(0)));
            }
            let key_head: String = e.get("pubkey").and_then(|v| v.as_str()).unwrap_or("").chars().take(16).collect();
            let seq = act.get("seq").and_then(|v| v.as_int()).unwrap_or(0);
            say(&format!("agent {} inscrit au registre des propositions (clé {}…), acte {} · agent {} registered at the proposals registry (key {}…), acte {}", agent, key_head, seq, agent, key_head, seq));
            let mut out = obj(vec![("agent".into(), Value::Str(s(agent))), ("dir".into(), Value::Str(dir.display().to_string())), ("act_seq".into(), act.get("seq").cloned().unwrap_or(Value::Null))]);
            merge(&mut out, &e);
            emit(&out);
            Ok(ok)
        }
        ("proposals", Some("register-signer")) => {
            let home = PathBuf::from(need("--home")?);
            let dir = dir_of(&home);
            let _key = queue_key(&home)?;
            let name = positional("--name", "NOM")?;
            let signer = register_signer(&dir, &name, need("--pubkey")?).map_err(|e| e.sentence())?;
            let pubkey = signer.get("pubkey").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let mut j = crate::write::Journal::open(&home).map_err(|e| e.to_string())?;
            j.lock()?;
            let act = j.append(ACT_SIGNER_REGISTERED, obj(vec![("name".into(), Value::Str(name.clone())), ("pubkey".into(), Value::Str(pubkey.clone()))]), STREAM, None)?;
            j.unlock();
            let seq = act.get("seq").and_then(|v| v.as_int()).unwrap_or(0);
            say(&format!("signataire {} inscrit (clé {}…), acte {} — toute acceptation exige sa contresignature · signer {} registered (key {}…), acte {} — every acceptance requires its countersignature", name, pubkey.chars().take(16).collect::<String>(), seq, name, pubkey.chars().take(16).collect::<String>(), seq));
            let mut out = obj(vec![("name".into(), Value::Str(name.clone())), ("dir".into(), Value::Str(dir.display().to_string())), ("act_seq".into(), act.get("seq").cloned().unwrap_or(Value::Null))]);
            merge(&mut out, &signer);
            emit(&out);
            Ok(ok)
        }
        ("proposals", Some("revoke-signer")) => {
            let home = PathBuf::from(need("--home")?);
            let dir = dir_of(&home);
            let _key = queue_key(&home)?;
            let name = positional("--name", "NOM")?;
            let reason = get("--reason").unwrap_or("");
            let signer = revoke_signer(&dir, &name, reason).map_err(|e| e.sentence())?;
            let mut j = crate::write::Journal::open(&home).map_err(|e| e.to_string())?;
            j.lock()?;
            let act = j.append(ACT_SIGNER_REVOKED, obj(vec![("name".into(), Value::Str(name.clone())), ("reason".into(), Value::Str(s(reason))), ("at".into(), signer.get("revoked").and_then(|r| r.get("at")).cloned().unwrap_or(Value::Null))]), STREAM, None)?;
            j.unlock();
            say(&format!("signataire {} révoqué, acte {} · signer {} revoked, acte {}", name, act.get("seq").and_then(|v| v.as_int()).unwrap_or(0), name, act.get("seq").and_then(|v| v.as_int()).unwrap_or(0)));
            emit(&obj(vec![("name".into(), Value::Str(name)), ("dir".into(), Value::Str(dir.display().to_string())), ("act_seq".into(), act.get("seq").cloned().unwrap_or(Value::Null)), ("revoked".into(), signer.get("revoked").cloned().unwrap_or(Value::Null))]));
            Ok(ok)
        }
        ("proposals", Some("countersign")) => {
            let home = PathBuf::from(need("--home")?);
            let dir = dir_of(&home);
            let key = queue_key(&home)?;
            let pid = positional("--id", "ID")?;
            let signer_key = read_key(Path::new(need("--key")?)).map_err(|e| e.sentence())?;
            let line = countersign(&dir, &key, &pid, &signer_key).map_err(|e| e.sentence())?;
            say(&format!("proposition {} contresignée par le signataire (fichier pending/{}.countersign) · proposal {} countersigned by the signer (file pending/{}.countersign)", pid, pid, pid, pid));
            let mut out = obj(vec![("id".into(), Value::Str(pid)), ("dir".into(), Value::Str(dir.display().to_string()))]);
            merge(&mut out, &line);
            emit(&out);
            Ok(ok)
        }
        ("proposals", Some("purge")) => {
            let home = PathBuf::from(need("--home")?);
            let dir = dir_of(&home);
            let key = queue_key(&home)?;
            let dry_run = flags.contains(&"--dry-run".to_string());
            let mut j = crate::write::Journal::open(&home).map_err(|e| e.to_string())?;
            j.lock()?;
            let r = purge(&mut j, &dir, &key, int_opt("--older-than")?, dry_run).map_err(|e| e.sentence())?;
            j.unlock();
            let n = |k: &str| r.get(k).and_then(|v| v.as_int()).unwrap_or(0);
            if n("purged") > 0 {
                say(&format!("{} proposition(s) jugée(s) purgée(s) ({} octets), {} gardée(s) non jugée(s), {} illisible(s), acte {} · {} judged proposal(s) purged ({} bytes), {} kept unjudged, {} unreadable, acte {}",
                             n("purged"), n("bytes"), n("kept_unjudged"), n("undecryptable"), r.get("act_seq").and_then(|v| v.as_int()).map(|x| x.to_string()).unwrap_or_else(|| "—".into()),
                             n("purged"), n("bytes"), n("kept_unjudged"), n("undecryptable"), r.get("act_seq").and_then(|v| v.as_int()).map(|x| x.to_string()).unwrap_or_else(|| "—".into())));
            } else {
                say(&format!("rien à purger : {} gardée(s) non jugée(s), {} illisible(s) · nothing to purge: {} kept unjudged, {} unreadable", n("kept_unjudged"), n("undecryptable"), n("kept_unjudged"), n("undecryptable")));
            }
            let mut out = obj(vec![("dir".into(), Value::Str(dir.display().to_string()))]);
            merge(&mut out, &r);
            emit(&out);
            Ok(ok)
        }
        ("proposals", Some("witnesses")) => {
            let home = PathBuf::from(need("--home")?);
            let dir = dir_of(&home);
            let _key = queue_key(&home)?;
            let out_path = get("--out").map(PathBuf::from);
            let mut j = crate::write::Journal::open(&home).map_err(|e| e.to_string())?;
            j.lock()?;
            let r = export_witnesses(&mut j, out_path.as_deref()).map_err(|e| e.sentence())?;
            j.unlock();
            let digest = r.get("digest").and_then(|v| v.as_str()).unwrap_or("").chars().take(16).collect::<String>();
            say(&format!("manifeste des témoins exporté : {} contresignature(s), condensat {}…, acte {} · witnesses' manifest exported: {} countersignature(s), digest {}…, acte {}",
                         r.get("count").and_then(|v| v.as_int()).unwrap_or(0), digest, r.get("act_seq").and_then(|v| v.as_int()).unwrap_or(0), r.get("count").and_then(|v| v.as_int()).unwrap_or(0), digest, r.get("act_seq").and_then(|v| v.as_int()).unwrap_or(0)));
            let mut out = obj(vec![("dir".into(), Value::Str(dir.display().to_string()))]);
            merge(&mut out, &r);
            emit(&out);
            Ok(ok)
        }
        ("proposals", Some("revoke")) => {
            let home = PathBuf::from(need("--home")?);
            let dir = dir_of(&home);
            let _key = queue_key(&home)?;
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
            let home = PathBuf::from(need("--home")?);
            let dir = dir_of(&home);
            let key = queue_key(&home)?;
            let items = list_pending(&dir, &key).map_err(|e| e.sentence())?;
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
            let key = queue_key(&home)?;
            let mut j = crate::write::Journal::open(&home).map_err(|e| e.to_string())?;
            j.lock()?;
            let r = collect(&mut j, &dir, &key).map_err(|e| e.sentence())?;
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
            let key = queue_key(&home)?;
            let mut j = crate::write::Journal::open(&home).map_err(|e| e.to_string())?;
            j.lock()?;
            let mut results = Vec::new();
            let mut all_ok = true;
            for pid in &ids {
                let r = if sub == "accept" { accept(&mut j, &dir, pid, &key) } else { reject(&mut j, &dir, pid, reason, &key) };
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

// -- l'analyseur d'horodatage, lu date par date · the timestamp parser, read date by date
#[cfg(test)]
mod iso_trials {
    use super::*;

    #[test]
    fn iso_epoch_reads_the_extended_forms_and_refuses_the_impossible_ones() {
        // l'époque se lit à la seconde près, siècles bissextiles compris ; un décalage se pose comme UTC ; la fraction de seconde s'oublie ·
        // the epoch reads to the second, leap centuries included; an offset is taken as UTC; the fraction of a second is forgotten
        for (text, want) in [
            ("1970-01-01T00:00:00Z", 0),
            ("2000-02-29T12:34:56Z", 951_827_696),
            ("2024-12-31T23:59:59Z", 1_735_689_599),
            ("1999-12-31T23:59:59Z", 946_684_799),
            ("1900-03-01T00:00:00Z", -2_203_891_200),
            ("2000-03-01T00:00:00Z", 951_868_800),
            ("1600-01-01T00:00:00Z", -11_676_096_000),
            ("9999-12-31T23:59:59Z", 253_402_300_799),
            ("2026-12-31T10:00:00+02:00", 1_798_711_200),
            ("2026-12-31T10:00:00", 1_798_711_200),
            ("2026-12-31 10:00:00Z", 1_798_711_200),
            ("2026-12-31T10:00:00.123456Z", 1_798_711_200),
            (" 2026-12-31T10:00:00Z ", 1_798_711_200),
        ] {
            assert_eq!(iso_epoch(text), Some(want), "{}", text);
        }
        // un mois impossible, un jour impossible, une seconde de plus, une fraction qui n'est pas chiffre · an impossible month, an impossible day,
        // one second too many, a fraction that is no digit
        for text in [
            "2026-13-01T00:00:00Z", "2026-00-10T00:00:00Z", "2026-02-29T00:00:00Z", "1900-02-29T00:00:00Z", "2000-02-30T00:00:00Z", "2026-04-31T00:00:00Z",
            "2026-12-31T24:00:00Z", "2026-12-31T23:60:00Z", "2026-12-31T23:59:60Z", "2026-12-31T23:59:00.1aZ", "2026-12-31", "2026-12-31T10",
            "0000-01-01T00:00:00Z", "10000-01-01T00:00:00Z", "x",
        ] {
            assert_eq!(iso_epoch(text), None, "{}", text);
        }
        // les jours des mois, siècles compris · the months' days, centuries included
        for (y, m, want) in [(2024, 2, 29), (1900, 2, 28), (2000, 2, 29), (2026, 2, 28), (2026, 4, 30), (2026, 1, 31), (2026, 12, 31), (2026, 7, 31)] {
            assert_eq!(days_in_month(y, m), want, "{}-{}", y, m);
        }
        // les jours depuis l'époque · the days since the epoch
        for (y, m, d, want) in [(1970, 1, 1, 0), (2000, 3, 1, 11_017), (1969, 12, 31, -1), (1, 1, 1, -719_162), (9999, 12, 31, 2_932_896), (1900, 3, 1, -25_508)] {
            assert_eq!(days_from_civil(y, m, d), want, "{}-{}-{}", y, m, d);
        }
        assert_eq!(act_epoch(Some(&Value::Int(42))), Some(42));
        assert_eq!(act_epoch(Some(&Value::Str("1970-01-01T00:00:00Z".into()))), Some(0));
        assert_eq!(act_epoch(None), None);
    }

    #[test]
    fn truthy_reads_every_shape_and_the_boundary_allows_its_own_folder() {
        for (v, want) in [
            (None, false), (Some(Value::Null), false), (Some(Value::Bool(false)), false), (Some(Value::Bool(true)), true),
            (Some(Value::Int(0)), false), (Some(Value::Int(1)), true), (Some(Value::Int(-1)), true),
            (Some(Value::Str(String::new())), false), (Some(Value::Str("x".into())), true),
            (Some(Value::Arr(vec![])), false), (Some(Value::Arr(vec![Value::Int(1)])), true),
            (Some(Value::Obj(vec![])), false), (Some(Value::Obj(vec![("k".into(), Value::Int(1))])), true),
        ] {
            assert_eq!(truthy(v.as_ref()), want, "{}", v.map(|x| format!("{:?}", x)).unwrap_or_default());
        }
        // la frontière lit son propre dossier (son fsync) et refuse ce qui n'y est pas · the boundary reads its own folder (its fsync) and refuses what is not there
        let dir = std::env::temp_dir().join(format!("triade-rs-allowance-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let a = allowance(&dir);
        assert!(a.allows(&dir, false, "open"));
        assert!(a.allows(&dir.join(PENDING), false, "open"));
        assert!(!a.allows(&dir.join("..").join("elsewhere"), false, "open"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
