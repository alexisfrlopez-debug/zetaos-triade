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

REGISTRY = "agents.json"
STATE = "state.json"
STATE_TMP = "state.json.tmp"
LOCK = ".lock"
PENDING = "pending"
DONE = "done"
REFUSALS = "refusals.jsonl"
REFUSALS_OLD = "refusals.1.jsonl"
PENDING_PATH = re.compile(r"^pending/[0-9a-f]{16}\.json$")    # ce que le serveur écrit — rien d'autre · what the server writes — nothing else

ACT_COUNTERSIGNED, ACT_REJECTED, ACT_CALLS = "proposal.countersigned", "proposal.rejected", "proposals.calls"
ACT_REGISTERED, ACT_REVOKED = "agent.registered", "agent.revoked"
ACTS = (ACT_COUNTERSIGNED, ACT_REJECTED, ACT_CALLS, ACT_REGISTERED, ACT_REVOKED)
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
            return rel in self.READABLE or bool(re.match(r"^(pending|done)/[0-9a-f]{16}\.json$", rel))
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
    """La file, vue du serveur : l'entrée d'une proposition sous ses contrôles · the queue as the server sees it: a proposal's intake under its controls."""

    def __init__(self, pdir: str):
        self.dir = os.path.abspath(pdir)
        self._folded = False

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
            for name in os.listdir(d):
                try:
                    p = json.loads(_read(os.path.join(d, name)).decode("utf-8"))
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
            _write_exclusive(os.path.join(self.dir, PENDING, "%s.json" % line["id"]), (canonical_json(p) + "\n").encode("utf-8"))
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


def read_proposal(pdir: str, pid: str) -> tuple[str, dict]:
    path = _pending_path(pdir, pid)
    try:
        raw = _read(path)
    except OSError as exc:
        raise ProposalError("no_such_proposal", "%s is not pending" % pid) from None
    try:
        p = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ProposalError("bad_schema", "%s is not JSON: %s" % (path, exc)) from None
    # un fichier ne se nomme pas lui-même vrai : l'identifiant se recalcule · a file does not call itself true: the identifier recomputes
    if not isinstance(p, dict) or set(p) != set(KEYS) or proposal_id(p) != pid:
        raise ProposalError("bad_schema", "%s does not hold the proposal its name announces" % path)
    return path, p


def already_judged(j, pid: str) -> dict | None:
    """L'acte du journal qui jugea déjà cette proposition, s'il existe · the journal act that already judged this proposal, if any."""
    for e in j.read():
        if e["type"] in (ACT_COUNTERSIGNED, ACT_REJECTED) and e["payload"].get("id") == pid:
            return e
    return None


def repair_state(pdir: str) -> dict:
    """L'état renaît de la file même : le rejeu se resserre sur les fichiers, les fenêtres closes s'effacent · the state is reborn
    from the queue itself: the replay memory tightens on the files, the closed windows vanish."""
    q = Queue(pdir)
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


def accept(j, pdir: str, pid: str) -> dict:
    """Le porteur contresigne : l'entrée proposée entre au journal PUIS l'acte qui la lie à son auteur · the holder countersigns: the proposed entry enters the journal, THEN the act binding it to its author."""
    prior = _judged_leftover(j, pdir, pid)
    if prior is not None:
        return prior
    path, p = read_proposal(pdir, pid)
    v = review(p, load_registry(pdir))
    if not v["valid"]:
        raise ProposalError("refused", "%s: 'triade proposals reject %s --reason …' records the refusal" % (v["why"], pid))
    e = j.append(p["type"], p["payload"], stream=p["stream"])
    a = j.append(ACT_COUNTERSIGNED, {"id": pid, "agent": p["agent"], "pseq": p["seq"], "nonce": p["nonce"], "sig": p["sig"],
                                      "entry_seq": e.seq, "type": p["type"], "stream": p["stream"]}, stream=STREAM)
    os.replace(path, os.path.join(pdir, DONE, os.path.basename(path)))
    return {"id": pid, "status": "accepted", "entry_seq": e.seq, "act_seq": a.seq, "type": p["type"], "stream": p["stream"], "agent": p["agent"]}


def reject(j, pdir: str, pid: str, reason: str) -> dict:
    """Le porteur refuse : l'acte entre au journal, la proposition s'archive · the holder refuses: the act enters the journal, the proposal is archived."""
    if not isinstance(reason, str) or not 1 <= len(reason) <= 512:
        raise ProposalError("bad_reason", "a rejection reason is 1..512 characters")
    prior = _judged_leftover(j, pdir, pid)
    if prior is not None:
        return prior
    path, p = read_proposal(pdir, pid)
    a = j.append(ACT_REJECTED, {"id": pid, "agent": p["agent"], "pseq": p["seq"], "nonce": p["nonce"], "sig": p["sig"], "reason": reason}, stream=STREAM)
    os.replace(path, os.path.join(pdir, DONE, os.path.basename(path)))
    return {"id": pid, "status": "rejected", "act_seq": a.seq, "agent": p["agent"]}


def list_pending(pdir: str) -> list[dict]:
    """La file telle que le porteur la relit · the queue as the holder re-reads it."""
    reg = load_registry(pdir)
    out = []
    d = os.path.join(pdir, PENDING)
    for name in sorted(os.listdir(d)) if os.path.isdir(d) else []:
        path = os.path.join(d, name)
        try:
            p = json.loads(_read(path).decode("utf-8"))
        except (OSError, UnicodeDecodeError, ValueError) as exc:
            out.append({"file": name, "valid": False, "why": "unreadable: %s" % exc})
            continue
        v = review(p, reg) if isinstance(p, dict) else {"valid": False, "why": "bad_schema: not an object"}
        v.pop("payload", None)
        out.append({**v, "file": name, "id": v.get("id") or name[:-5]})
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


def collect(j, pdir: str) -> dict:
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
        with Queue(pdir)._locked() as state:
            for a in state["agents"].values():
                a["window"] = [w for w in a.get("window", []) if isinstance(w, list) and len(w) == 2 and now - w[0] < HOUR]
    except ProposalError as exc:
        if exc.reason != "state_unreadable":
            raise
        repair_state(pdir)
    return {"calls": len(calls), "acts": acts}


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
