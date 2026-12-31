"""TRIADE v2 — la voie d'écriture gouvernée : la file des propositions.

UN AGENT PROPOSE, LE PORTEUR CONTRESIGNE · AN AGENT PROPOSES, THE HOLDER COUNTERSIGNS
Le serveur `triade-mcp` ne tient aucune clé et n'écrit jamais au journal. Quand le
porteur ouvre la voie AU LANCEMENT (`--proposals DOSSIER`), un agent inscrit au registre
peut déposer — signée de SA clé de proposition, jamais de la graine — une entrée
PROPOSÉE. Elle entre dans une file HORS du journal, sous des contrôles nommés : schéma
versionné et canonique (`proposal-schema-v1.json`), signature à la clé inscrite au
registre, types et flux permis, aléa et numéro de séquence jamais vus, quotas horaires
et bornes de la file. Chaque appel — accepté ou refusé — est tracé à l'instant même
dans le journal des appels (`refusals.jsonl`) : un refus est une trace, jamais un
silence. Rien n'entre au journal signé qu'au geste du porteur : `triade proposals
accept`, `reject`, `collect`. Le porteur seul signe.

LA FILE · THE QUEUE
    DOSSIER/agents.json        le registre — écrit par le porteur, lu par le serveur, jamais écrit par lui
    DOSSIER/state.json         rejeu et quotas — écrit par le serveur sous verrou (.lock)
    DOSSIER/pending/<id>.json  la file — écrite par le serveur (0600, création exclusive), déplacée par le porteur
    DOSSIER/done/<id>.json     les propositions jugées — déplacées par le porteur
    DOSSIER/refusals.jsonl     le journal des appels — écrit par le serveur, recueilli par le porteur
    DOSSIER/refusals.1.jsonl   la génération précédente — recueillie par le porteur, puis effacée
    DOMICILE/keys/queue.key    la clef de la file — fondée par le porteur ('register'), jamais par le serveur ; les fichiers de
                               la file sont chiffrés à cette clef (ChaCha20-Poly1305, en-tête TRIADE-Q1) ; le serveur la reçoit
                               du lanceur par un descripteur hérité (TRIADE_QUEUE_KEY_FD), jamais par un chemin du coffre

LA SECONDE TRANCHE · THE SECOND TRANCHE
    La purge ('purge') n'efface que des propositions JUGÉES au journal, après réécriture aléatoire ; les manifestes de témoins
    ('witnesses', 'check-witnesses') livrent à un tiers les (agent, séquence, identifiant, signature) contresignés, signés par la
    clef du journal — deux manifestes qui disent deux identifiants sous un même (agent, séquence) nomment une équivocation ;
    le quota par session ('--session-quota N' au serveur) borne les acceptations d'un lancement ; un signataire distinct du
    porteur, inscrit au registre ('register-signer'), contresigne de SA clé ('countersign') avant toute acceptation — ce qu'on
    voit est ce qu'on signe, à deux.

The server holds no key and never writes the journal. When the holder opens the route
AT LAUNCH (`--proposals DIR`), a registered agent may lay a PROPOSED entry, signed with
ITS proposal key — never with the seed. The proposal enters a queue OUTSIDE the journal,
under named controls: a versioned, canonical schema, the signature checked against the
registry's key, allowed types and streams, a nonce and a sequence number never seen
before, hourly quotas and the queue's bounds. Every call — accepted or refused — is traced
at once in the call log: a refusal is a trace, never a silence. Nothing enters the signed
journal but by the holder's gesture: `triade proposals accept`, `reject`, `collect`.
The holder alone signs.
"""
from __future__ import annotations

import contextlib
import fcntl
import json
import os
import re
import stat
import time
from typing import Any

from . import crypto
from .journal import MAX_PAYLOAD_BYTES, PayloadError, canonical_json
from .journal import _fsync_dir, _now as _ts

SCHEMA = "triade/proposal/v1"
SCHEMA_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "proposal-schema-v1.json")
SIGNED = ("schema", "agent", "seq", "nonce", "type", "stream", "payload")   # ce qui se signe · what is signed
KEYS = SIGNED + ("sig",)
AGENT_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9:._-]{0,127}$")                   # type et flux : plus stricts que le journal · stricter than the journal
HEX64 = re.compile(r"^[0-9a-f]{64}$")
HEX128 = re.compile(r"^[0-9a-f]{128}$")
NONCE = re.compile(r"^[0-9a-f]{32}$")
ID16 = re.compile(r"^[0-9a-f]{16}$")
MAX_SEQ = 2 ** 53 - 1
NONCE_MEMORY = 256                        # aléas retenus par agent · nonces kept per agent
HOUR = 3600
QUOTAS = {"entries_per_hour": 60, "bytes_per_hour": 1 << 20, "max_payload_bytes": 64 << 10}
QUOTA_BOUNDS = {"entries_per_hour": (1, 100_000), "bytes_per_hour": (1, 1 << 30), "max_payload_bytes": (1, MAX_PAYLOAD_BYTES)}
MAX_PENDING = 1000                        # la file tient au plus · the queue holds at most
MAX_PENDING_BYTES = 64 << 20
REFUSALS_ROTATE_BYTES = 1 << 20           # le journal des appels tourne à · the call log rotates at
COLLECT_CHUNK = 500                       # lignes par acte `proposals.calls` · lines per `proposals.calls` act
LOCK_TIMEOUT = 10.0
SESSION_QUOTA = 200                       # acceptations par lancement du serveur · acceptations per server launch
SESSION_QUOTA_BOUND = (1, MAX_PENDING)
QUEUE_KEY = "queue.key"                   # dans le coffre du domicile · in the home's vault
QUEUE_KEY_FD_ENV = "TRIADE_QUEUE_KEY_FD"  # le descripteur hérité qui porte la clef · the inherited descriptor carrying the key
QUEUE_MAGIC = b"TRIADE-Q1"                # l'en-tête des fichiers chiffrés, et leur donnée associée · the encrypted files' header, and their associated data
NONCE_BYTES = 12
COUNTSIGN_SCHEMA = "triade/countersign/v1"
WITNESS_SCHEMA = "triade/witnesses/v1"
COUNTSIGN = ".countersign"

REGISTRY = "agents.json"
STATE = "state.json"
STATE_TMP = "state.json.tmp"
LOCK = ".lock"
PENDING = "pending"
DONE = "done"
REFUSALS = "refusals.jsonl"
REFUSALS_OLD = "refusals.1.jsonl"
PENDING_PATH = re.compile(r"^pending/[0-9a-f]{16}\.json$")    # ce que le serveur écrit — rien d'autre · what the server writes — nothing else
COUNTSIGN_PATH = re.compile(r"^pending/[0-9a-f]{16}\.countersign$")   # ce que le signataire distinct écrit, hors du serveur · what the distinct signer writes, outside the server

ACT_COUNTERSIGNED, ACT_REJECTED, ACT_CALLS = "proposal.countersigned", "proposal.rejected", "proposals.calls"
ACT_REGISTERED, ACT_REVOKED = "agent.registered", "agent.revoked"
ACT_SIGNER_REGISTERED, ACT_SIGNER_REVOKED = "signer.registered", "signer.revoked"
ACT_PURGED, ACT_WITNESSES, ACT_QUEUE_ENCRYPTED = "proposals.purged", "witnesses.exported", "queue.encrypted"
ACTS = (ACT_COUNTERSIGNED, ACT_REJECTED, ACT_CALLS, ACT_REGISTERED, ACT_REVOKED, ACT_SIGNER_REGISTERED, ACT_SIGNER_REVOKED, ACT_PURGED, ACT_WITNESSES, ACT_QUEUE_ENCRYPTED)
STREAM = "proposals"


class ProposalError(Exception):
    """Un refus nommé · a named refusal."""

    def __init__(self, reason: str, detail: str = ""):
        super().__init__("%s: %s" % (reason, detail) if detail else reason)
        self.reason, self.detail = reason, detail


# ---------------------------------------------------------------------------------------------- la forme signée
def signed_text(proposal: dict) -> str:
    """Le JSON canonique des sept champs signés · the canonical JSON of the seven signed fields."""
    return canonical_json({k: proposal[k] for k in SIGNED})


def message(proposal: dict) -> bytes:
    """Ce qui se signe et se vérifie · what is signed and verified."""
    return signed_text(proposal).encode("utf-8")


def proposal_id(proposal: dict) -> str:
    """L'identifiant de la proposition : seize hexes de l'empreinte du signé · the proposal's identifier: sixteen hexes of the signed form's digest."""
    return crypto.sha256(message(proposal)).hex()[:16]


def validate_shape(proposal: Any) -> None:
    """La forme selon le schéma v1 : les huit champs, exactement, chacun à son motif ; le signé se recalcule — un flottant,
    un entier hors I-JSON sont refusés, jamais réparés · the shape per schema v1: the eight fields, exactly, each to its
    pattern; the signed form recomputes — a float, an integer outside I-JSON is refused, never repaired."""
    if not isinstance(proposal, dict):
        raise ProposalError("bad_schema", "a proposal must be a JSON object")
    if set(proposal) != set(KEYS):
        raise ProposalError("bad_schema", "fields must be exactly %s — got %s" % (", ".join(KEYS), ", ".join(sorted(proposal)) or "none"))
    if proposal["schema"] != SCHEMA:
        raise ProposalError("bad_schema", "schema must be %s" % SCHEMA)
    for field, rx in (("agent", AGENT_ID), ("type", NAME), ("stream", NAME), ("nonce", NONCE), ("sig", HEX128)):
        if not isinstance(proposal[field], str) or not rx.match(proposal[field]):
            raise ProposalError("bad_schema", "%s must match %s" % (field, rx.pattern))
    seq = proposal["seq"]
    if isinstance(seq, bool) or not isinstance(seq, int) or not 1 <= seq <= MAX_SEQ:
        raise ProposalError("bad_schema", "seq must be an integer in 1..%d" % MAX_SEQ)
    if not isinstance(proposal["payload"], dict):
        raise ProposalError("bad_schema", "payload must be an object")
    try:
        signed_text(proposal)
    except PayloadError as exc:
        raise ProposalError("not_canonical", str(exc)) from None


def check_signature(proposal: dict, pubkey_hex: str) -> bool:
    """La signature à la clé inscrite au registre · the signature against the registry's key."""
    return crypto.ed25519_verify(bytes.fromhex(pubkey_hex), message(proposal), bytes.fromhex(proposal["sig"]))


def payload_bytes(proposal: dict) -> int:
    return len(canonical_json(proposal["payload"]).encode("utf-8"))


# ---------------------------------------------------------------------------------------------- le registre — geste du porteur
def registry_path(pdir: str) -> str:
    return os.path.join(pdir, REGISTRY)


def load_registry(pdir: str) -> dict:
    """Le registre LU, jamais réparé : illisible ou mal formé, il se refuse nommément · the registry READ, never repaired: unreadable or malformed, it is refused by name."""
    try:
        with open(registry_path(pdir), "rb") as fh:
            raw = fh.read()
    except OSError as exc:
        raise ProposalError("registry_unreadable", "%s: %s" % (REGISTRY, exc.strerror or exc)) from None
    try:
        reg = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ProposalError("registry_invalid", "%s is not JSON: %s" % (REGISTRY, exc)) from None
    if not isinstance(reg, dict) or reg.get("v") != 1 or not isinstance(reg.get("agents"), dict):
        raise ProposalError("registry_invalid", "%s must be an object of v 1 with an 'agents' object" % REGISTRY)
    for aid, e in reg["agents"].items():
        if not isinstance(aid, str) or not AGENT_ID.match(aid) or not isinstance(e, dict) \
                or not isinstance(e.get("pubkey"), str) or not HEX64.match(e["pubkey"]):
            raise ProposalError("registry_invalid", "agent %s: a registered agent needs an identifier and a 64-lowercase-hex pubkey" % aid)
    return reg


def save_registry(pdir: str, reg: dict) -> None:
    path = registry_path(pdir)
    fd = os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, (json.dumps(reg, sort_keys=True, indent=1, ensure_ascii=False) + "\n").encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)
    os.chmod(path + ".tmp", 0o600)
    os.replace(path + ".tmp", path)
    _fsync_dir(pdir)


def queue_key_path(home: str) -> str:
    """La clef de la file vit au coffre du domicile, jamais dans la file · the queue key lives in the home's vault, never in the queue."""
    return os.path.join(home, "keys", QUEUE_KEY)


def found_queue_key(home: str) -> bytes:
    """La clef de la file naît au geste du porteur — 32 octets, 0600, création exclusive ; déjà posée, elle se lit, jamais ne se remplace ·
    the queue key is born by the holder's gesture — 32 bytes, 0600, exclusive creation; already laid, it is read, never replaced."""
    kdir = os.path.join(home, "keys")
    os.makedirs(kdir, mode=0o700, exist_ok=True)
    path = queue_key_path(home)
    if os.path.exists(path):
        return read_queue_key_file(path)
    try:
        _write_exclusive(path, crypto.random_bytes(32))
    except FileExistsError:
        pass                                      # deux fondations à la fois : la première fait foi · two foundations at once: the first rules
    return read_queue_key_file(path)


def read_queue_key_file(path: str) -> bytes:
    """La clef de la file, 32 octets en 0600 ou plus strict · the queue key: 32 bytes at 0600 or stricter."""
    try:
        st = os.stat(path)
    except OSError as exc:
        raise ProposalError("no_queue_key", "%s: %s — 'triade proposals register' founds it" % (path, exc.strerror or exc)) from None
    if st.st_size != 32:
        raise ProposalError("bad_queue_key", "the queue key %s must hold 32 bytes, not %d" % (path, st.st_size))
    if stat.S_IMODE(st.st_mode) & 0o177:
        raise ProposalError("bad_queue_key", "the queue key %s must bear mode 0600 or stricter" % path)
    return _read(path)


def load_queue_key(home: str) -> bytes:
    """La clef de la file, telle que le serveur la reçoit : par le descripteur hérité du lanceur quand il existe, sinon au coffre — et avant
    que la garde ne se pose · the queue key as the server receives it: through the launcher's inherited descriptor when there is one, else
    at the vault — and before the guard is laid."""
    fd_env = os.environ.get(QUEUE_KEY_FD_ENV)
    if fd_env:
        try:
            fd = int(fd_env)
        except ValueError:
            raise ProposalError("bad_queue_key", "%s must be a descriptor number, not %r" % (QUEUE_KEY_FD_ENV, fd_env)) from None
        if fd < 3:
            raise ProposalError("bad_queue_key", "%s must name a descriptor above 2" % QUEUE_KEY_FD_ENV)
        try:
            key = os.read(fd, 33)
            os.close(fd)
        except OSError as exc:
            raise ProposalError("bad_queue_key", "descriptor %s: %s" % (fd_env, exc.strerror or exc)) from None
        if len(key) != 32:
            raise ProposalError("bad_queue_key", "descriptor %s carries %d bytes, not 32" % (fd_env, len(key)))
        os.environ.pop(QUEUE_KEY_FD_ENV, None)
        return key
    return read_queue_key_file(queue_key_path(home))


def seal_queue(key: bytes, plaintext: bytes) -> bytes:
    """Un fichier de la file : en-tête, aléa de 12 octets, chiffre et scellé à l'en-tête comme donnée associée · a queue file: header, a
    12-byte nonce, encrypted and sealed with the header as associated data."""
    nonce = crypto.random_bytes(NONCE_BYTES)
    return QUEUE_MAGIC + nonce + crypto.aead_encrypt(key, nonce, plaintext, QUEUE_MAGIC)


def open_queue(key: bytes, blob: bytes) -> bytes:
    """Un fichier de la file relu : l'en-tête, l'aléa, le déchiffrement — un fichier altéré, d'une autre clef ou en clair se refuse nommément ·
    a queue file re-read: the header, the nonce, the decryption — an altered file, of another key or in the clear, is refused by name."""
    if len(blob) < len(QUEUE_MAGIC) + NONCE_BYTES + 16 or not blob.startswith(QUEUE_MAGIC):
        raise ProposalError("ciphertext_bad", "not a sealed queue file (header %s)" % QUEUE_MAGIC.decode("ascii"))
    nonce, ct = blob[len(QUEUE_MAGIC):len(QUEUE_MAGIC) + NONCE_BYTES], blob[len(QUEUE_MAGIC) + NONCE_BYTES:]
    try:
        return crypto.aead_decrypt(key, nonce, ct, QUEUE_MAGIC)
    except (ValueError, crypto.InvalidTag):
        raise ProposalError("ciphertext_bad", "the sealed queue file does not open at the queue key") from None


def encrypt_clear_queue(pdir: str, key: bytes) -> int:
    """Une file née sous la première tranche, en clair, se chiffre sur place au geste du porteur — seuls les fichiers lisibles en clair
    bougent · a queue born under the first tranche, in the clear, is encrypted in place by the holder's gesture — only the files readable
    in the clear move."""
    n = 0
    for sub in (PENDING, DONE):
        d = os.path.join(pdir, sub)
        if not os.path.isdir(d):
            continue
        for name in sorted(os.listdir(d)):
            path = os.path.join(d, name)
            try:
                blob = _read(path)
            except OSError:
                continue
            if blob.startswith(QUEUE_MAGIC) or not PENDING_PATH.match("%s/%s" % (sub, name)):
                continue
            try:
                p = json.loads(blob.decode("utf-8"))
                validate_shape(p)
                plain = (canonical_json(p) + "\n").encode("utf-8")
            except (UnicodeDecodeError, ValueError, ProposalError):
                continue                     # un fichier en clair illisible ne se répare pas · an unreadable clear file is not repaired
            if plain != blob:
                continue                     # une forme non canonique ne se rejoue pas : le porteur la voit à la liste · a non-canonical form is not replayed
            tmp = path + ".tmp"
            _write_exclusive(tmp, seal_queue(key, plain))
            os.replace(tmp, path)
            n += 1
    return n


def check_dir(pdir: str) -> None:
    """Le dossier de la file, tel que le porteur le pose : 0700, sa file et ses jugés présents — le serveur ne le fonde jamais · the
    queue's directory as the holder lays it: 0700, its pending and done folders present — the server never founds it."""
    if not os.path.isdir(pdir):
        raise ProposalError("no_proposals_dir", "%s is not a directory — 'triade proposals register' founds it" % pdir)
    mode = stat.S_IMODE(os.stat(pdir).st_mode)
    if mode != 0o700:
        raise ProposalError("bad_mode", "%s must bear mode 0700, not %o" % (pdir, mode))
    for sub in (PENDING, DONE):
        if not os.path.isdir(os.path.join(pdir, sub)):
            raise ProposalError("no_proposals_dir", "%s lacks its '%s' folder — 'triade proposals register' founds it" % (pdir, sub))


class Allowance:
    """Ce que le serveur peut toucher dans le dossier des propositions — et rien d'autre : écrire aux chemins nommés (l'état, son
    reliquat, le verrou, la file, le journal des appels), renommer aux deux paires nommées, lire le registre, l'état et la file · what
    the server may touch in the proposals directory — nothing else: write the named paths (the state, its leftover, the lock, the
    queue, the call log), rename at the two named pairs, read the registry, the state and the queue."""

    RENAMES = frozenset({(STATE_TMP, STATE), (REFUSALS, REFUSALS_OLD)})
    READABLE = frozenset(("", ".", PENDING, DONE, REGISTRY, STATE, LOCK, REFUSALS, REFUSALS_OLD))

    def __init__(self, pdir: str):
        self.dir = os.path.abspath(pdir)

    def _rel(self, path: str) -> str | None:
        p = os.path.abspath(path)
        if p != self.dir and not p.startswith(self.dir + os.sep):
            return None
        return os.path.relpath(p, self.dir)

    def rename(self, src: str, dst: str) -> bool:
        a, b = self._rel(src), self._rel(dst)
        return a is not None and (a, b) in self.RENAMES

    def __call__(self, path: str, writing: bool, op: str = "open") -> bool:
        rel = self._rel(path)
        if rel is None:
            return False
        if not writing:
            return rel in self.READABLE or bool(re.match(r"^(pending|done)/[0-9a-f]{16}\.json$", rel)) or bool(COUNTSIGN_PATH.match(rel))
        if op == "remove":
            return rel == STATE_TMP
        if op in ("replace", "rename"):
            return False                                  # le renommage se juge à ses deux bouts · a rename is judged at both its ends
        return rel in (STATE_TMP, LOCK, REFUSALS) or bool(PENDING_PATH.match(rel))   # l'état se lit, se renomme — jamais ne s'ouvre en écriture · the state is read, renamed — never opened for writing


def allowance(pdir: str) -> Allowance:
    return Allowance(pdir)


def found(pdir: str) -> None:
    """Le dossier des propositions naît ici, au geste du porteur — jamais sous le serveur · the proposals directory is born here, by the holder's gesture — never under the server."""
    os.makedirs(pdir, mode=0o700, exist_ok=True)
    os.chmod(pdir, 0o700)
    for sub in (PENDING, DONE):
        os.makedirs(os.path.join(pdir, sub), mode=0o700, exist_ok=True)


def register(pdir: str, agent: str, pubkey: str, *, types: list[str] | None = None, streams: list[str] | None = None,
             entries_per_hour: int = QUOTAS["entries_per_hour"], bytes_per_hour: int = QUOTAS["bytes_per_hour"],
             max_payload_bytes: int = QUOTAS["max_payload_bytes"], replace: bool = False) -> dict:
    """Inscrit un agent et sa clé de proposition · registers an agent and its proposal key."""
    found(pdir)
    if not isinstance(agent, str) or not AGENT_ID.match(agent):
        raise ProposalError("bad_agent", "an agent's identifier matches %s" % AGENT_ID.pattern)
    if not isinstance(pubkey, str) or not HEX64.match(pubkey):
        raise ProposalError("bad_pubkey", "a proposal public key is 64 lowercase hex characters")
    quotas = {"entries_per_hour": entries_per_hour, "bytes_per_hour": bytes_per_hour, "max_payload_bytes": max_payload_bytes}
    for k, (lo, hi) in QUOTA_BOUNDS.items():
        if isinstance(quotas[k], bool) or not isinstance(quotas[k], int) or not lo <= quotas[k] <= hi:
            raise ProposalError("bad_quota", "%s must be an integer in %d..%d" % (k, lo, hi))
    for k, names in (("types", types), ("streams", streams)):
        if names is not None and (not isinstance(names, list) or not all(isinstance(n, str) and NAME.match(n) for n in names)):
            raise ProposalError("bad_schema", "%s must be a list of names matching %s" % (k, NAME.pattern))
    reg = load_registry(pdir) if os.path.exists(registry_path(pdir)) else {"v": 1, "agents": {}}
    if agent in reg["agents"] and not replace:
        raise ProposalError("agent_exists", "%s is registered — revoke it, or register again with --replace" % agent)
    reg["agents"][agent] = {"pubkey": pubkey.lower(), "types": sorted(set(types)) if types else None,
                            "streams": sorted(set(streams)) if streams else None, **quotas, "revoked": None}
    save_registry(pdir, reg)
    return reg["agents"][agent]


def revoke(pdir: str, agent: str, reason: str = "") -> dict:
    """Révoque seule la clé d'un agent · revokes one agent's key alone."""
    reg = load_registry(pdir)
    e = reg["agents"].get(agent)
    if e is None:
        raise ProposalError("unknown_agent", "%s is not registered" % agent)
    e["revoked"] = {"at": _ts(), "reason": reason}
    save_registry(pdir, reg)
    return e


# ---------------------------------------------------------------------------------------------- la file — sous le serveur
def _read(path: str) -> bytes:
    with open(path, "rb") as fh:
        return fh.read()


def _write_exclusive(path: str, data: bytes, mode: int = 0o600) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        if os.write(fd, data) != len(data):
            raise ProposalError("short_write", path)
        os.fsync(fd)
    finally:
        os.close(fd)
    _fsync_dir(os.path.dirname(path))


class Queue:
    """La file, vue du serveur : l'entrée d'une proposition sous ses contrôles — fichiers scellés à la clef de la file, quota par
    lancement · the queue as the server sees it: a proposal's intake under its controls — files sealed at the queue key, a quota per launch."""

    def __init__(self, pdir: str, key: bytes, session_quota: int = SESSION_QUOTA):
        if not isinstance(key, bytes) or len(key) != 32:
            raise ProposalError("bad_queue_key", "a queue key is 32 bytes")
        if isinstance(session_quota, bool) or not isinstance(session_quota, int) or not SESSION_QUOTA_BOUND[0] <= session_quota <= SESSION_QUOTA_BOUND[1]:
            raise ProposalError("bad_session_quota", "a session quota is an integer in %d..%d" % SESSION_QUOTA_BOUND)
        self.dir = os.path.abspath(pdir)
        self.key = key
        self.session_quota = session_quota
        self.session_accepted = 0
        self.session_refused = 0
        self._folded = False

    def session_line(self) -> dict:
        """Le bilan d'un lancement, pour le journal des appels · a launch's balance, for the call log."""
        return {"kind": "session", "ts": _ts(), "accepted": self.session_accepted, "refused": self.session_refused, "quota": self.session_quota}

    def _read_queue_file(self, path: str) -> dict:
        """Un fichier de la file, déchiffré et relu · a queue file, decrypted and re-read."""
        try:
            raw = _read(path)
        except OSError as exc:
            raise ProposalError("io_error", "%s: %s" % (path, exc.strerror or exc)) from None
        try:
            p = json.loads(open_queue(self.key, raw).decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise ProposalError("bad_schema", "%s is not JSON: %s" % (path, exc)) from None
        if not isinstance(p, dict) or set(p) != set(KEYS):
            raise ProposalError("bad_schema", "%s does not hold a proposal of schema %s" % (path, SCHEMA))
        return p

    def _write_queue_file(self, path: str, p: dict) -> None:
        """Un fichier de la file, scellé à la clef — 0600, création exclusive · a queue file, sealed at the key — 0600, exclusive creation."""
        _write_exclusive(path, seal_queue(self.key, (canonical_json(p) + "\n").encode("utf-8")))

    # -- le journal des appels
    def _log_full(self) -> bool:
        """Deux générations pleines, non recueillies : la file se ferme — nulle acceptation sans trace · two full generations, ungathered: the queue closes — no acceptance without a trace."""
        path = os.path.join(self.dir, REFUSALS)
        try:
            return os.path.getsize(path) >= REFUSALS_ROTATE_BYTES and os.path.exists(os.path.join(self.dir, REFUSALS_OLD))
        except OSError:
            return False

    def _log(self, line: dict) -> None:
        path = os.path.join(self.dir, REFUSALS)
        full = self._log_full()
        try:
            full = full or os.path.getsize(path) >= REFUSALS_ROTATE_BYTES
        except OSError:
            full = full
        if full:
            if os.path.exists(os.path.join(self.dir, REFUSALS_OLD)):
                raise ProposalError("log_full", "the call log holds two generations: run 'triade proposals collect'")
            os.replace(path, os.path.join(self.dir, REFUSALS_OLD))     # la génération précédente attend le porteur · the previous generation awaits the holder
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.write(fd, (canonical_json(line) + "\n").encode("utf-8"))
            os.fsync(fd)
        finally:
            os.close(fd)

    # -- l'état : rejeu et quotas
    def _blank(self) -> dict:
        return {"v": 1, "agents": {}}

    def _load_state(self) -> dict:
        path = os.path.join(self.dir, STATE)
        try:
            raw = _read(path)
        except FileNotFoundError:
            return self._blank()
        except OSError as exc:
            raise ProposalError("state_unreadable", "%s: %s" % (STATE, exc.strerror or exc)) from None
        try:
            st = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise ProposalError("state_unreadable", "%s is not JSON (%s): run 'triade proposals collect' to rewrite it" % (STATE, exc)) from None
        if not isinstance(st, dict) or st.get("v") != 1 or not isinstance(st.get("agents"), dict):
            raise ProposalError("state_unreadable", "%s must be an object of v 1 with an 'agents' object: run 'triade proposals collect'" % STATE)
        return st

    def _fold(self, st: dict) -> dict:
        """La mémoire du rejeu se resserre sur les fichiers mêmes de la file : une proposition qui eut un fichier est vue, quand même
        son état serait perdu · the replay memory is tightened on the queue's own files: a proposal that had a file is seen, even were its state lost."""
        if self._folded:
            return st
        for sub in (PENDING, DONE):
            d = os.path.join(self.dir, sub)
            if not os.path.isdir(d):
                continue
            for name in sorted(os.listdir(d)):
                if not re.match(r"^[0-9a-f]{16}\.json$", name):
                    continue                     # un nom qui n'est pas celui d'une proposition ne se lit même pas · a name that is not a proposal's is not even read
                try:
                    p = self._read_queue_file(os.path.join(d, name))
                    validate_shape(p)
                except (OSError, UnicodeDecodeError, ValueError, ProposalError):
                    continue                    # un fichier illisible ne se répare pas ; il ne compte pas non plus · an unreadable file is not repaired; nor does it count
                a = st["agents"].setdefault(p["agent"], {"last_seq": 0, "nonces": [], "window": []})
                a["last_seq"] = max(a.get("last_seq", 0), p["seq"])
                if p["nonce"] not in a["nonces"]:
                    a["nonces"] = (a["nonces"] + [p["nonce"]])[-NONCE_MEMORY:]
        self._folded = True
        return st

    def _save_state(self, st: dict) -> None:
        tmp, path = os.path.join(self.dir, STATE_TMP), os.path.join(self.dir, STATE)
        if os.path.exists(tmp):
            os.remove(tmp)                   # le reste d'une sauvegarde coupée — jamais lu · the leftover of a cut save — never read
        _write_exclusive(tmp, (json.dumps(st, sort_keys=True, indent=1) + "\n").encode("utf-8"))
        os.replace(tmp, path)
        _fsync_dir(self.dir)

    @contextlib.contextmanager
    def _locked(self):
        """Le verrou de la file : l'état se charge sous lui, ne se sauve qu'aux sorties normales · the queue's lock: the state loads under it, and saves only on normal exits."""
        fd = os.open(os.path.join(self.dir, LOCK), os.O_RDWR | os.O_CREAT, 0o600)
        deadline = time.monotonic() + LOCK_TIMEOUT
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() > deadline:
                    os.close(fd)
                    raise ProposalError("queue_busy", "another process holds the proposals queue (timeout %.0fs)" % LOCK_TIMEOUT) from None
                time.sleep(0.02)
        try:
            st = self._fold(self._load_state())
            yield st
            self._save_state(st)
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)

    def pending_stats(self) -> dict:
        count = size = 0
        d = os.path.join(self.dir, PENDING)
        if os.path.isdir(d):
            for name in os.listdir(d):
                count += 1
                try:
                    size += os.path.getsize(os.path.join(d, name))
                except OSError:
                    pass
        return {"count": count, "bytes": size}

    def intake(self, proposal: Any, now: float | None = None) -> dict:
        """Une proposition entre dans la file, ou se refuse nommément — et se trace dans les deux cas · a proposal enters the queue, or is refused by name — and is traced either way."""
        now = int(time.time() if now is None else now)        # des secondes entières : l'état voyage en JSON strict, sans flottant · whole seconds: the state travels in strict JSON, no float
        line = {"ts": _ts(), "agent": None, "id": None, "seq": None, "nonce": None}
        try:
            validate_shape(proposal)
        except ProposalError as exc:
            a = proposal.get("agent") if isinstance(proposal, dict) else None
            if isinstance(a, str) and AGENT_ID.match(a):
                line["agent"] = a
            self._refuse(line, exc)
        agent = proposal["agent"]
        line.update(agent=agent, seq=proposal["seq"], nonce=proposal["nonce"], id=proposal_id(proposal))
        try:
            self._admit(proposal, line, now)
        except ProposalError as exc:
            self._refuse(line, exc)
        except OSError as exc:
            self._refuse(line, ProposalError("io_error", "%s: %s" % (getattr(exc, "filename", None) or "", exc.strerror or exc)))
        out = {"ok": True, "id": line["id"], "agent": agent, "seq": proposal["seq"], "type": proposal["type"], "stream": proposal["stream"],
               "journal_written": False, "pending": self.pending_stats()["count"]}
        self._log({**line, "accepted": True, "reason": None, "detail": ""})
        return out

    def _refuse(self, line: dict, exc: ProposalError) -> None:
        self.session_refused += 1
        try:
            self._log({**line, "accepted": False, "reason": exc.reason, "detail": exc.detail[:256]})
        except ProposalError as log_exc:
            raise log_exc from None            # le journal des appels déborde : le refus se dit, la file se ferme · the call log overflows: the refusal is said, the queue closes
        raise exc from None

    def _admit(self, p: dict, line: dict, now: float) -> None:
        if self._log_full():
            raise ProposalError("log_full", "the call log holds two generations: run 'triade proposals collect'")
        reg = load_registry(self.dir)                 # registry_unreadable / registry_invalid se refusent nommément · refused by name
        e = reg["agents"].get(p["agent"])
        if e is None:
            raise ProposalError("unknown_agent", "%s is not registered at %s" % (p["agent"], REGISTRY))
        if e.get("revoked"):
            raise ProposalError("revoked", "%s was revoked at %s" % (p["agent"], e["revoked"].get("at")))
        if not check_signature(p, e["pubkey"]):
            raise ProposalError("bad_signature", "the signature does not verify at %s's registered key" % p["agent"])
        for k in ("types", "streams"):
            allowed = e.get(k)
            if allowed is not None and p["type" if k == "types" else "stream"] not in allowed:
                raise ProposalError("not_allowed", "%s is not among %s's allowed %s" % (p["type" if k == "types" else "stream"], p["agent"], k))
        size = payload_bytes(p)
        if size > e["max_payload_bytes"]:
            raise ProposalError("payload_too_large", "%d bytes, %d allowed" % (size, e["max_payload_bytes"]))
        if self.session_accepted >= self.session_quota:
            raise ProposalError("quota_session", "%d proposals accepted in this session, %d allowed: the holder relaunches the server" % (self.session_accepted, self.session_quota))
        with self._locked() as st:
            a = st["agents"].setdefault(p["agent"], {"last_seq": 0, "nonces": [], "window": []})
            a.setdefault("nonces", [])
            a.setdefault("window", [])
            a.setdefault("last_seq", 0)
            if p["seq"] <= a["last_seq"]:
                raise ProposalError("replay", "sequence %d already reached or passed (%d): sign a new proposal with the next number" % (p["seq"], a["last_seq"]))
            if p["nonce"] in a["nonces"]:
                raise ProposalError("replay", "nonce already seen: sign a new proposal with a fresh nonce")
            window = [w for w in a["window"] if isinstance(w, list) and len(w) == 2 and now - w[0] < HOUR]
            if len(window) >= e["entries_per_hour"]:
                raise ProposalError("quota", "%d entries in the hour, %d allowed: wait or ask the holder" % (len(window), e["entries_per_hour"]))
            if sum(w[1] for w in window) + size > e["bytes_per_hour"]:
                raise ProposalError("quota", "%d bytes in the hour, %d allowed: wait or ask the holder" % (sum(w[1] for w in window) + size, e["bytes_per_hour"]))
            stats = self.pending_stats()
            if stats["count"] + 1 > MAX_PENDING or stats["bytes"] + size > MAX_PENDING_BYTES:
                raise ProposalError("queue_full", "%d proposals pending (%d bytes): the holder reviews them with 'triade proposals list'" % (stats["count"], stats["bytes"]))
            self._write_queue_file(os.path.join(self.dir, PENDING, "%s.json" % line["id"]), p)
            self.session_accepted += 1
            a["last_seq"] = p["seq"]
            a["nonces"] = (a["nonces"] + [p["nonce"]])[-NONCE_MEMORY:]
            a["window"] = window + [[now, size]]


# ---------------------------------------------------------------------------------------------- le jugement — geste du porteur
def review(proposal: Any, reg: dict) -> dict:
    """Ce que le porteur voit : la proposition relue, sa signature revérifiée au registre courant · what the holder sees: the proposal re-read, its signature re-verified against the current registry."""
    try:
        validate_shape(proposal)
    except ProposalError as exc:
        return {"valid": False, "why": str(exc)}
    pid = proposal_id(proposal)
    e = reg["agents"].get(proposal["agent"])
    if e is None:
        return {"valid": False, "why": "unknown_agent: %s is no longer registered" % proposal["agent"], "id": pid}
    if e.get("revoked"):
        return {"valid": False, "why": "revoked: %s was revoked at %s" % (proposal["agent"], e["revoked"].get("at")), "id": pid}
    if not check_signature(proposal, e["pubkey"]):
        return {"valid": False, "why": "bad_signature: the signature does not verify at the registered key", "id": pid}
    return {"valid": True, "why": None, "id": pid, "agent": proposal["agent"], "seq": proposal["seq"], "type": proposal["type"],
            "stream": proposal["stream"], "payload_bytes": payload_bytes(proposal), "payload": proposal["payload"]}


def _pending_path(pdir: str, pid: str) -> str:
    if not isinstance(pid, str) or not ID16.match(pid):
        raise ProposalError("no_such_proposal", "a proposal is named by its sixteen-hex identifier")
    return os.path.join(pdir, PENDING, "%s.json" % pid)


def _queue(pdir: str, key: bytes) -> Queue:
    return Queue(pdir, key)


def read_proposal(pdir: str, pid: str, key: bytes) -> tuple[str, dict]:
    """Une proposition en file, déchiffrée à la clef de la file et relue · a queued proposal, decrypted at the queue key and re-read."""
    path = _pending_path(pdir, pid)
    q = _queue(pdir, key)
    try:
        raw = _read(path)
    except OSError as exc:
        raise ProposalError("no_such_proposal", "%s is not pending" % pid) from None
    p = q._read_queue_file(path)
    # un fichier ne se nomme pas lui-même vrai : l'identifiant se recalcule · a file does not call itself true: the identifier recomputes
    if proposal_id(p) != pid:
        raise ProposalError("bad_schema", "%s does not hold the proposal its name announces" % path)
    return path, p


# ---------------------------------------------------------------------------------------------- le signataire distinct — geste du signataire
def signer_of(reg: dict) -> dict | None:
    """Le signataire inscrit et non révoqué, s'il existe · the registered, unrevoked signer, if any."""
    s = reg.get("signer")
    if isinstance(s, dict) and not s.get("revoked") and isinstance(s.get("pubkey"), str) and HEX64.match(s["pubkey"]):
        return s
    return None


def register_signer(pdir: str, name: str, pubkey: str) -> dict:
    """Inscrit le signataire distinct du porteur — un seul à la fois · registers the signer distinct from the holder — one at a time."""
    found(pdir)
    if not isinstance(name, str) or not AGENT_ID.match(name):
        raise ProposalError("bad_signer", "a signer's name matches %s" % AGENT_ID.pattern)
    if not isinstance(pubkey, str) or not HEX64.match(pubkey):
        raise ProposalError("bad_pubkey", "a signer's public key is 64 lowercase hex characters")
    reg = load_registry(pdir) if os.path.exists(registry_path(pdir)) else {"v": 1, "agents": {}}
    prior = reg.get("signer")
    if isinstance(prior, dict) and not prior.get("revoked") and prior.get("name") != name:
        raise ProposalError("signer_exists", "%s is the registered signer — revoke it, or register again under its name" % prior.get("name"))
    reg["signer"] = {"name": name, "pubkey": pubkey.lower(), "registered_at": _ts(), "revoked": None}
    save_registry(pdir, reg)
    return reg["signer"]


def revoke_signer(pdir: str, name: str, reason: str = "") -> dict:
    """Révoque le signataire inscrit · revokes the registered signer."""
    reg = load_registry(pdir)
    s = reg.get("signer")
    if not isinstance(s, dict) or s.get("name") != name or s.get("revoked"):
        raise ProposalError("unknown_signer", "%s is not the registered signer" % name)
    s["revoked"] = {"at": _ts(), "reason": reason}
    save_registry(pdir, reg)
    return s


def countersign_message(pid: str, agent: str, pseq: int) -> bytes:
    """Ce que le signataire distinct signe : le schéma, l'identifiant, l'agent, son numéro · what the distinct signer signs: the schema, the identifier, the agent, its number."""
    return ("%s|%s|%s|%d" % (COUNTSIGN_SCHEMA, pid, agent, pseq)).encode("utf-8")


def countersign(pdir: str, key: bytes, pid: str, signer_key: bytes) -> dict:
    """Le signataire distinct contresigne de SA clé : le fichier entre en file, 0600, création exclusive — hors du serveur · the distinct
    signer countersigns with ITS key: the file enters the queue, 0600, exclusive creation — outside the server."""
    reg = load_registry(pdir)
    s = signer_of(reg)
    if s is None:
        raise ProposalError("no_signer", "no signer is registered — 'triade proposals register-signer NOM --pubkey …'")
    _, p = read_proposal(pdir, pid, key)
    if len(signer_key) != 32:
        raise ProposalError("bad_key", "a signer's key is 32 bytes")
    if crypto.ed25519_publickey(signer_key).hex() != s["pubkey"]:
        raise ProposalError("bad_signer_key", "this key is not the registered key of signer %s" % s["name"])
    line = {"schema": COUNTSIGN_SCHEMA, "id": pid, "agent": p["agent"], "pseq": p["seq"], "sig": crypto.ed25519_sign(signer_key, countersign_message(pid, p["agent"], p["seq"])).hex()}
    path = os.path.join(pdir, PENDING, "%s%s" % (pid, COUNTSIGN))
    try:
        _write_exclusive(path, (canonical_json(line) + "\n").encode("utf-8"))
    except FileExistsError:
        raise ProposalError("countersign_exists", "%s is already countersigned" % pid) from None
    return line


def read_countersign(pdir: str, pid: str, reg: dict, agent: str, pseq: int) -> dict:
    """La contresignature du signataire distinct, vérifiée à SA clé inscrite — absente ou fausse, nommée · the distinct signer's
    countersignature, verified at ITS registered key — absent or false, named."""
    s = signer_of(reg)
    if s is None:
        return {"signer": None, "csig": None}
    path = os.path.join(pdir, PENDING, "%s%s" % (pid, COUNTSIGN))
    try:
        raw = _read(path)
    except OSError:
        raise ProposalError("countersigner_missing", "a signer is registered (%s): %s awaits its countersignature — 'triade proposals countersign %s --key …'" % (s["name"], pid, pid)) from None
    try:
        line = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ProposalError("countersigner_bad", "%s is not JSON: %s" % (path, exc)) from None
    if not isinstance(line, dict) or set(line) != {"schema", "id", "agent", "pseq", "sig"} or line.get("schema") != COUNTSIGN_SCHEMA \
            or not isinstance(line.get("sig"), str) or not HEX128.match(line["sig"]):
        raise ProposalError("countersigner_bad", "%s does not hold a %s countersignature" % (path, COUNTSIGN_SCHEMA))
    if line["id"] != pid or line["agent"] != agent or line["pseq"] != pseq \
            or not crypto.ed25519_verify(bytes.fromhex(s["pubkey"]), countersign_message(pid, line["agent"], line["pseq"]), bytes.fromhex(line["sig"])):
        raise ProposalError("countersigner_bad", "the countersignature does not verify at signer %s's registered key, or binds another proposal" % s["name"])
    return {"signer": s["name"], "csig": line["sig"]}


def already_judged(j, pid: str) -> dict | None:
    """L'acte du journal qui jugea déjà cette proposition, s'il existe · the journal act that already judged this proposal, if any."""
    for e in j.read():
        if e["type"] in (ACT_COUNTERSIGNED, ACT_REJECTED) and e["payload"].get("id") == pid:
            return e
    return None


def repair_state(pdir: str, key: bytes) -> dict:
    """L'état renaît de la file même : le rejeu se resserre sur les fichiers, les fenêtres closes s'effacent · the state is reborn
    from the queue itself: the replay memory tightens on the files, the closed windows vanish."""
    q = Queue(pdir, key)
    q._folded = False
    try:
        with q._locked() as state:
            pass
    except ProposalError as exc:
        if exc.reason != "state_unreadable":
            raise
        # l'état illisible s'efface AVANT le verrou suivant : le blanc puis le resserrament · the unreadable state vanishes BEFORE the next lock: blank, then tightening
        fd = os.open(os.path.join(pdir, STATE), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, (json.dumps(q._blank(), sort_keys=True, indent=1) + "\n").encode("utf-8"))
            os.fsync(fd)
        finally:
            os.close(fd)
        q._folded = False
        with q._locked() as state:
            pass
    return {"repaired": True}


def _judged_leftover(j, pdir: str, pid: str) -> dict | None:
    """Une proposition déjà jugée au journal, dont le fichier attend encore en file ou au lieu des jugés · a proposal already judged at the journal, whose file still awaits in the queue or in the judged ones."""
    prior = already_judged(j, pid)
    if prior is None:
        return None
    pending = _pending_path(pdir, pid)
    if os.path.exists(pending):
        os.replace(pending, os.path.join(pdir, DONE, os.path.basename(pending)))   # un reste de coupure après le geste · a leftover of a cut after the gesture
    return {"id": pid, "status": "already_judged", "act": prior["type"], "act_seq": prior["seq"], "entry_seq": prior["payload"].get("entry_seq")}


def accept(j, pdir: str, pid: str, key: bytes) -> dict:
    """Le porteur contresigne : l'entrée proposée entre au journal PUIS l'acte qui la lie à son auteur · the holder countersigns: the proposed entry enters the journal, THEN the act binding it to its author."""
    prior = _judged_leftover(j, pdir, pid)
    if prior is not None:
        return prior
    path, p = read_proposal(pdir, pid, key)
    reg = load_registry(pdir)
    v = review(p, reg)
    if not v["valid"]:
        raise ProposalError("refused", "%s: 'triade proposals reject %s --reason …' records the refusal" % (v["why"], pid))
    # un signataire distinct inscrit : sa contresignature se lit et se vérifie AVANT toute écriture au journal · a registered distinct
    # signer: its countersignature is read and verified BEFORE any writing to the journal
    cs = read_countersign(pdir, pid, reg, p["agent"], p["seq"])
    e = j.append(p["type"], p["payload"], stream=p["stream"])
    act = {"id": pid, "agent": p["agent"], "pseq": p["seq"], "nonce": p["nonce"], "sig": p["sig"],
           "entry_seq": e.seq, "type": p["type"], "stream": p["stream"]}
    if cs["signer"] is not None:
        act["signer"], act["csig"] = cs["signer"], cs["csig"]
    a = j.append(ACT_COUNTERSIGNED, act, stream=STREAM)
    os.replace(path, os.path.join(pdir, DONE, os.path.basename(path)))
    cpath = os.path.join(pdir, PENDING, "%s%s" % (pid, COUNTSIGN))
    if os.path.exists(cpath):
        os.replace(cpath, os.path.join(pdir, DONE, os.path.basename(cpath)))
    out = {"id": pid, "status": "accepted", "entry_seq": e.seq, "act_seq": a.seq, "type": p["type"], "stream": p["stream"], "agent": p["agent"]}
    if cs["signer"] is not None:
        out["signer"] = cs["signer"]
    return out


def reject(j, pdir: str, pid: str, reason: str, key: bytes) -> dict:
    """Le porteur refuse : l'acte entre au journal, la proposition s'archive · the holder refuses: the act enters the journal, the proposal is archived."""
    if not isinstance(reason, str) or not 1 <= len(reason) <= 512:
        raise ProposalError("bad_reason", "a rejection reason is 1..512 characters")
    prior = _judged_leftover(j, pdir, pid)
    if prior is not None:
        return prior
    path, p = read_proposal(pdir, pid, key)
    a = j.append(ACT_REJECTED, {"id": pid, "agent": p["agent"], "pseq": p["seq"], "nonce": p["nonce"], "sig": p["sig"], "reason": reason}, stream=STREAM)
    os.replace(path, os.path.join(pdir, DONE, os.path.basename(path)))
    cpath = os.path.join(pdir, PENDING, "%s%s" % (pid, COUNTSIGN))
    if os.path.exists(cpath):
        os.replace(cpath, os.path.join(pdir, DONE, os.path.basename(cpath)))
    return {"id": pid, "status": "rejected", "act_seq": a.seq, "agent": p["agent"]}


def list_pending(pdir: str, key: bytes) -> list[dict]:
    """La file telle que le porteur la relit · the queue as the holder re-reads it."""
    reg = load_registry(pdir)
    q = _queue(pdir, key)
    out = []
    d = os.path.join(pdir, PENDING)
    for name in sorted(os.listdir(d)) if os.path.isdir(d) else []:
        path = os.path.join(d, name)
        if not name.endswith(".json"):
            continue                             # la contresignature d'un signataire se dit à sa proposition · a signer's countersignature is told at its proposal
        try:
            p = q._read_queue_file(path)
        except (OSError, UnicodeDecodeError, ValueError, ProposalError) as exc:
            out.append({"file": name, "valid": False, "why": "unreadable: %s" % exc})
            continue
        v = review(p, reg) if isinstance(p, dict) else {"valid": False, "why": "bad_schema: not an object"}
        v.pop("payload", None)
        pid = v.get("id") or name[:-5]
        v["countersigned"] = os.path.exists(os.path.join(d, "%s%s" % (pid, COUNTSIGN))) if signer_of(reg) else None
        out.append({**v, "file": name, "id": pid})
    return out


def read_calls(pdir: str) -> list[dict]:
    """Les lignes du journal des appels, des deux générations, illisibles exclues · the call log's lines, of both generations, the unreadable left out."""
    out = []
    for name in (REFUSALS_OLD, REFUSALS):
        path = os.path.join(pdir, name)
        if not os.path.exists(path):
            continue
        for raw in _read(path).split(b"\n"):
            if not raw.strip():
                continue                  # une ligne coupée ne se répare pas · a torn line is not repaired
            try:
                out.append(json.loads(raw.decode("utf-8")))
            except (UnicodeDecodeError, ValueError):
                continue
    return out


def collect(j, pdir: str, key: bytes) -> dict:
    """Le porteur recueille le journal des appels au journal signé, puis le vide · the holder gathers the call log into the signed journal, then empties it."""
    calls = read_calls(pdir)
    acts = 0
    for i in range(0, len(calls), COLLECT_CHUNK):
        chunk = calls[i:i + COLLECT_CHUNK]
        j.append(ACT_CALLS, {"calls": chunk, "first": chunk[0].get("ts"), "last": chunk[-1].get("ts"), "count": len(chunk)}, stream=STREAM)
        acts += 1
    for name in (REFUSALS, REFUSALS_OLD):
        path = os.path.join(pdir, name)
        if name == REFUSALS and os.path.exists(path):
            with open(path, "r+b") as fh:          # tronqué, jamais retiré : le serveur y écrit encore · truncated, never removed: the server still writes there
                fh.truncate(0)
                fh.flush()
                os.fsync(fh.fileno())
        elif os.path.exists(path):
            os.remove(path)
    # l'état se réécrit, nettoya de ses fenêtres closes ; illisible, il renaît de la file même · the state is rewritten, cleared of its closed windows; unreadable, it is reborn from the queue itself
    now = int(time.time())
    try:
        with _queue(pdir, key)._locked() as state:
            for a in state["agents"].values():
                a["window"] = [w for w in a.get("window", []) if isinstance(w, list) and len(w) == 2 and now - w[0] < HOUR]
    except ProposalError as exc:
        if exc.reason != "state_unreadable":
            raise
        repair_state(pdir, key)
    return {"calls": len(calls), "acts": acts}


# ---------------------------------------------------------------------------------------------- la purge — geste du porteur
def _epoch(ts: Any) -> int | None:
    """L'horodatage ISO 8601 d'un acte en secondes entières (une date sans fuseau se lit UTC) ; illisible, None · an act's ISO 8601
    timestamp in whole seconds (a date without a zone reads UTC); unreadable, None."""
    if isinstance(ts, (int, float)) and not isinstance(ts, bool):
        return int(ts)
    if not isinstance(ts, str):
        return None
    import datetime
    s = ts.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.datetime.fromisoformat(s)
    except ValueError:
        return None
    return int(dt.replace(tzinfo=datetime.timezone.utc).timestamp())


def judged_acts(j) -> dict[str, int | None]:
    """Les identifiants jugés au journal et l'horodatage de leur acte, lus en une passe · the identifiers judged at the journal and their act's timestamp, read in one pass."""
    out: dict[str, int | None] = {}
    for e in j.read():
        if e["type"] in (ACT_COUNTERSIGNED, ACT_REJECTED):
            pid = e["payload"].get("id")
            if pid not in out:
                out[pid] = _epoch(e.get("ts"))
    return out


def purge(j, pdir: str, key: bytes, older_than: int | None = None, dry_run: bool = False) -> dict:
    """Le porteur purge les jugés : seules les propositions JUGÉES au journal s'effacent, réécrites d'octets aléatoires avant de disparaître
    (destruction à la mesure du système de fichiers, dite telle) ; une proposition jugée sans acte au journal reste, nommée · the holder
    purges the judged: only proposals JUDGED at the journal vanish, rewritten with random bytes before they leave (a destruction worth
    the file system's, said so); a judged file with no act at the journal stays, named."""
    if older_than is not None and (isinstance(older_than, bool) or not isinstance(older_than, int) or older_than < 0):
        raise ProposalError("bad_older_than", "--older-than is a number of seconds, 0 or more")
    q = _queue(pdir, key)
    judged = judged_acts(j)
    out = {"purged": 0, "bytes": 0, "kept_unjudged": 0, "undecryptable": 0, "ids": [], "dry_run": bool(dry_run)}
    d = os.path.join(pdir, DONE)
    names = sorted(os.listdir(d)) if os.path.isdir(d) else []
    for name in names:
        if not name.endswith(".json"):
            continue
        path = os.path.join(d, name)
        pid = name[:-5]
        try:
            st = os.stat(path)
        except OSError:
            continue
        try:
            p = q._read_queue_file(path)
        except (OSError, ProposalError):
            out["undecryptable"] += 1      # un fichier qui ne s'ouvre pas ne s'efface pas : le porteur le voit · a file that does not open does not vanish: the holder sees it
            continue
        if not ID16.match(pid) or proposal_id(p) != pid:
            out["undecryptable"] += 1
            continue
        at = judged.get(pid)
        # non jugée au journal, ou jugée trop récemment pour l'âge demandé (un acte sans horodatage vaut récent) · not judged at the
        # journal, or judged too recently for the asked age (an act without a timestamp reads as recent)
        if pid not in judged or (older_than is not None and (at is None or int(time.time()) - at < older_than)):
            out["kept_unjudged"] += 1
            continue
        out["purged"] += 1
        out["bytes"] += st.st_size
        if len(out["ids"]) < COLLECT_CHUNK:
            out["ids"].append(pid)
        if dry_run:
            continue
        # réécriture aléatoire de la même longueur, synchronisée, puis retrait · random rewriting of the same length, synchronised, then removal
        fd = os.open(path, os.O_WRONLY)
        try:
            os.write(fd, crypto.random_bytes(st.st_size))
            os.fsync(fd)
        finally:
            os.close(fd)
        os.remove(path)
        cpath = os.path.join(d, "%s%s" % (pid, COUNTSIGN))
        if os.path.exists(cpath):
            os.remove(cpath)
    if out["purged"] and not dry_run:
        _fsync_dir(d)
        a = j.append(ACT_PURGED, {"count": out["purged"], "bytes": out["bytes"], "ids": out["ids"], "older_than": older_than}, stream=STREAM)
        out["act_seq"] = a.seq
    return out


# ---------------------------------------------------------------------------------------------- les témoins d'équivocation — geste du porteur, lecture du tiers
def witness_message(digest: str) -> bytes:
    """Ce que la clef du journal signe : le schéma et le condensat · what the journal's key signs: the schema and the digest."""
    return ("%s|%s" % (WITNESS_SCHEMA, digest)).encode("utf-8")


def witness_manifest(j, first_seq: int | None = None) -> dict:
    """Le manifeste des témoins : chaque acte de contresignature du journal, par (agent, séquence) — identifiant et signature de l'agent —
    scellé par un condensat, signé par la clef du journal · the witnesses' manifest: every countersignature act of the journal, by
    (agent, sequence) — the agent's identifier and signature — sealed by a digest, signed by the journal's key."""
    entries = []
    first, last = None, None
    for e in j.read():
        if first is None:
            first = e["seq"]
        last = e["seq"]
        if e["type"] != ACT_COUNTERSIGNED:
            continue
        if first_seq is not None and e["seq"] < first_seq:
            continue
        pl = e["payload"]
        entries.append({"agent": pl["agent"], "pseq": pl["pseq"], "id": pl["id"], "sig": pl["sig"]})
    entries.sort(key=lambda x: (x["agent"], x["pseq"], x["id"]))
    digest = crypto.sha256(canonical_json(entries).encode("utf-8")).hex()
    m = {"schema": WITNESS_SCHEMA, "pubkey": j.public_key().hex() if j.public_key() else None, "first_seq": first, "last_seq": last,
         "count": len(entries), "digest": digest, "entries": entries}
    if j._seed is None:
        raise ProposalError("unsigned_journal", "the journal holds no signing key: a witnesses' manifest is signed by the journal's key")
    m["sig"] = crypto.ed25519_sign(j._seed, witness_message(digest)).hex()
    return m


def export_witnesses(j, out: str | None = None) -> dict:
    """Le porteur exporte le manifeste des témoins — un acte entre au journal · the holder exports the witnesses' manifest — an act enters the journal."""
    m = witness_manifest(j)
    if out:
        os.makedirs(os.path.dirname(os.path.abspath(out)) or ".", mode=0o700, exist_ok=True)
        with open(out, "w", encoding="utf-8") as fh:
            fh.write(canonical_json(m) + "\n")
    a = j.append(ACT_WITNESSES, {"count": m["count"], "first_seq": m["first_seq"], "last_seq": m["last_seq"], "digest": m["digest"]}, stream=STREAM)
    return {"act_seq": a.seq, "count": m["count"], "digest": m["digest"], "out": out, "manifest": None if out else m}


def check_witnesses(a_path: str, b_path: str, expect_a: str | None = None, expect_b: str | None = None) -> dict:
    """Un tiers lit deux manifestes : chaque signature se vérifie à la clef publiée du manifeste (et à la clef attendue, quand le tiers
    l'épingle) ; un même (agent, séquence) qui dit deux identifiants différents est une ÉQUIVOCATION, les deux signatures à l'appui · a
    third party reads two manifests: every signature verifies at the manifest's published key (and at the expected key, when the third
    party pins it); one (agent, sequence) telling two different identifiers is an EQUIVOCATION, both signatures in support."""
    out = {"equivocations": [], "shared": 0, "agents": [], "manifests": []}
    seen: dict[str, dict[str, tuple[str, str]]] = {}
    for label, path, expect in (("a", a_path, expect_a), ("b", b_path, expect_b)):
        try:
            with open(path, "rb") as fh:
                m = json.loads(fh.read().decode("utf-8"))
        except (OSError, UnicodeDecodeError, ValueError) as exc:
            raise ProposalError("bad_witnesses", "%s: %s" % (path, exc)) from None
        if not isinstance(m, dict) or set(m) != {"schema", "pubkey", "first_seq", "last_seq", "count", "digest", "entries", "sig"} \
                or m["schema"] != WITNESS_SCHEMA or not isinstance(m["pubkey"], str) or not HEX64.match(m["pubkey"]) \
                or not isinstance(m["entries"], list) or not isinstance(m["sig"], str) or not HEX128.match(m["sig"]):
            raise ProposalError("bad_witnesses", "%s is not a %s manifest" % (path, WITNESS_SCHEMA))
        if expect and m["pubkey"] != expect.lower():
            raise ProposalError("unexpected_witness_key", "%s is signed by %s, not by the expected %s" % (path, m["pubkey"], expect.lower()))
        for x in m["entries"]:
            if not isinstance(x, dict) or set(x) != {"agent", "pseq", "id", "sig"} or not isinstance(x["agent"], str) or not AGENT_ID.match(x["agent"]) \
                    or isinstance(x["pseq"], bool) or not isinstance(x["pseq"], int) or not ID16.match(x["id"]) or not HEX128.match(x["sig"]):
                raise ProposalError("bad_witnesses", "%s holds a malformed entry" % path)
        digest = crypto.sha256(canonical_json(m["entries"]).encode("utf-8")).hex()
        if digest != m["digest"] or m["count"] != len(m["entries"]) \
                or not crypto.ed25519_verify(bytes.fromhex(m["pubkey"]), witness_message(m["digest"]), bytes.fromhex(m["sig"])):
            raise ProposalError("bad_witness_signature", "%s: the manifest's digest or signature does not verify" % path)
        out["manifests"].append({"path": path, "pubkey": m["pubkey"], "count": m["count"], "digest": m["digest"]})
        for x in m["entries"]:
            seen.setdefault("%s|%d" % (x["agent"], x["pseq"]), {})[label] = (x["id"], x["sig"])
    agents = set()
    for k, d in sorted(seen.items()):
        agent, pseq = k.rsplit("|", 1)
        agents.add(agent)
        if "a" in d and "b" in d:
            out["shared"] += 1
            if d["a"][0] != d["b"][0]:
                out["equivocations"].append({"agent": agent, "pseq": int(pseq), "ids": [d["a"][0], d["b"][0]], "sigs": [d["a"][1], d["b"][1]]})
    out["agents"] = sorted(agents)
    out["equivocal"] = bool(out["equivocations"])
    return out


# ---------------------------------------------------------------------------------------------- l'agent signe — dans son bac
def keygen(path: str) -> str:
    """Une clé de proposition neuve : 32 octets, 0600, création exclusive — dans le bac de l'agent, jamais au domicile · a fresh
    proposal key: 32 bytes, 0600, exclusive creation — in the agent's sandbox, never in the home."""
    seed = crypto.random_bytes(32)
    os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", mode=0o700, exist_ok=True)
    try:
        _write_exclusive(path, seed)
    except FileExistsError:
        raise ProposalError("key_exists", "%s already exists — never overwritten" % path) from None
    return crypto.ed25519_publickey(seed).hex()


def read_key(path: str) -> bytes:
    """La clé de proposition de l'agent, 32 octets en 0600 ou plus strict · the agent's proposal key: 32 bytes at 0600 or stricter."""
    st = os.stat(path)
    if st.st_size != 32:
        raise ProposalError("bad_key", "a proposal key is 32 bytes, %s is not" % path)
    if stat.S_IMODE(st.st_mode) & 0o177:
        raise ProposalError("bad_key_mode", "%s must bear mode 0600 or stricter" % path)
    return _read(path)


def sign(seed: bytes, agent: str, seq: int, type_: str, payload: dict, stream: str = "system", nonce: str | None = None) -> dict:
    """Une proposition signée : la forme validée d'abord, la signature ensuite · a signed proposal: the shape validated first, the signature next."""
    proposal = {"schema": SCHEMA, "agent": agent, "seq": seq, "nonce": nonce or crypto.random_bytes(16).hex(),
                "type": type_, "stream": stream, "payload": payload, "sig": "00" * 64}
    validate_shape(proposal)
    proposal["sig"] = crypto.ed25519_sign(seed, message(proposal)).hex()
    return proposal


def canonical(proposal: dict) -> str:
    """La forme qui voyage · the form that travels."""
    return canonical_json(proposal) + "\n"


def next_seq(counter: str) -> int:
    """Le compteur de séquence de l'agent, dans son bac · the agent's sequence counter, in its sandbox."""
    n = 0
    try:
        n = int(_read(counter).decode("ascii").strip() or "0")
    except FileNotFoundError:
        pass
    except (UnicodeDecodeError, ValueError):
        raise ProposalError("bad_counter", "%s does not hold an integer" % counter) from None
    if not 0 <= n < MAX_SEQ:
        raise ProposalError("bad_counter", "%s must hold an integer in 0..%d" % (counter, MAX_SEQ - 1))
    n += 1
    with open(counter, "w", encoding="ascii") as fh:
        fh.write("%d\n" % n)
    return n
