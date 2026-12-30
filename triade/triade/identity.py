"""La continuité d'identité — clef longue durée, déclaration de rotation pré-signée, séquestre à seuil · identity continuity — long-lived key, pre-signed rotation statement, threshold escrow.

FR — Trois gestes, aucun ne sortant la graine du domicile :
  1. LA DÉCLARATION DE ROTATION. La clef d'identité signe, de son vivant, un énoncé canonique : le projet, la clef
     (from), sa successeur si elle est déjà connue (to, sinon null), la date, la règle — « une clef n'est remplacée
     que par une clef nommée dans une déclaration signée par elle et ancrée chez un tiers ». L'énoncé est ancré au
     registre et chez l'autorité de temps comme un manifeste (`anchor.rekor_submit`, `anchor.tsa_submit`) : un tiers
     vérifie la signature avec la clef publique AUCUNE SECRETE, puis l'ancre.
  2. LE SÉQUESTRE À SEUIL. La graine (32 octets) est partagée en n morceaux par le schéma de Shamir sur GF(2^8),
     octet à octet ; k morceaux reconstruisent la graine, k−1 ne révèlent rien. Les morceaux partent en des lieux
     distincts ; aucun ne vit dans le domicile.
  3. LA RÉVOCATION. `revoke` écrit la déclaration de rotation signée (to = successeur) sous `keys/ROTATION` et
     l'entrée `identity.rotation` au journal ; `status` la relit. Un tiers vérifie la chaîne : déclaration signée par
     l'ancienne clef, ancrée, nommant la nouvelle — et la nouvelle clef signe un domicile dont la clef publiée est
     bien celle-là.
EN — Three steps, none taking the seed out of the home:
  1. THE ROTATION STATEMENT. The identity key signs, while it lives, a canonical statement: the project, the key
     (from), its successor when already known (to, else null), the date, the rule — "a key is replaced only by a key
     named in a statement it signed and anchored at a third party". The statement is anchored at the log and the time
     authority like a manifest; a third party verifies the signature with the PUBLIC key — no secret — then the anchor.
  2. THE THRESHOLD ESCROW. The seed (32 bytes) is split into n shares by Shamir's scheme over GF(2^8), byte by byte;
     k shares rebuild the seed, k−1 reveal nothing. The shares leave for distinct places; none lives in the home.
  3. THE REVOCATION. `revoke` writes the signed rotation statement (to = successor) under `keys/ROTATION` and the
     journal entry `identity.rotation`; `status` reads it back. A third party verifies the chain: statement signed by
     the former key, anchored, naming the new one — and the new key signs a home whose published key is that one.
"""
import datetime
import json
import os
import re
import secrets as _secrets

from . import crypto
from .journal import canonical_json, Journal, JournalError

DOMAIN = b"triale-rotation-v1\x00"
RULE = {"fr": "une clef n'est remplacée que par une clef nommée dans une déclaration signée par elle et ancrée chez un tiers",
        "en": "a key is replaced only by a key named in a statement it signed and anchored at a third party"}


class IdentityError(Exception):
    pass


# ------------------------------------------------------------------ la déclaration · the statement
def make_statement(project: str, from_pub: bytes, to_pub: bytes | None, issued: str | None = None) -> dict:
    issued = issued or datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {"_type": "triale-rotation-statement/v1", "project": project, "from": from_pub.hex(), "to": to_pub.hex() if to_pub else None,
            "issued": issued, "rule": RULE["fr"], "rule_en": RULE["en"]}


def sign_statement(statement: dict, seed: bytes) -> dict:
    from_pub = crypto.ed25519_publickey(seed)
    if statement["from"] != from_pub.hex():
        raise IdentityError("statement: the signing seed is not the key named as 'from' · la graine qui signe n'est pas la clef dite « from »")
    doc = dict(statement)
    sig = crypto.ed25519_sign(seed, DOMAIN + canonical_json(doc).encode("utf-8")).hex()
    doc["signature"] = {"algorithm": "Ed25519", "domain": "triale-rotation-v1", "public_key": from_pub.hex(), "value": sig}
    return doc


def statement_hash(doc: dict) -> str:
    """L'empreinte de l'énoncé signé (sans la signature), celle qu'ancre le registre · the signed statement's fingerprint (without the signature), the one the log anchors."""
    return crypto.sha256(DOMAIN + canonical_json({k: v for k, v in doc.items() if k != "signature"}).encode("utf-8")).hex()


def verify_statement(doc: dict, expected_from: str | None = None) -> dict:
    """Vérifie une déclaration sans aucun secret · verifies a statement with no secret at all."""
    errors = []
    if doc.get("_type") != "triale-rotation-statement/v1":
        errors.append("type: not a rotation statement · n'est pas une déclaration de rotation")
    sig = doc.get("signature") or {}
    body = {k: v for k, v in doc.items() if k != "signature"}
    try:
        pub = bytes.fromhex(doc.get("from", ""))
        ok = crypto.ed25519_verify(pub, DOMAIN + canonical_json(body).encode("utf-8"), bytes.fromhex(sig.get("value", "")))
    except (ValueError, TypeError) as exc:
        ok, errors = False, errors + ["signature: malformed · mal formée (%s)" % exc]
    if not ok:
        errors.append("signature: does not hold for the key named as 'from' · ne tient pas pour la clef dite « from »")
    if sig.get("public_key") and sig.get("public_key") != doc.get("from"):
        errors.append("signature: names another key than 'from' · nomme une autre clef que « from »")
    if expected_from and doc.get("from") != expected_from:
        errors.append("from: not the expected key · n'est pas la clef attendue (%s)" % expected_from)
    if doc.get("to") is not None and not re.fullmatch(r"[0-9a-f]{64}", str(doc.get("to"))):
        errors.append("to: malformed public key · clef publique mal formée")
    return {"ok": not errors, "errors": errors, "from": doc.get("from"), "to": doc.get("to"), "issued": doc.get("issued"), "hash": statement_hash(doc)}


# ------------------------------------------------------------------ le séquestre de Shamir · Shamir's escrow
# tables de Galois GF(2^8), polynôme 0x11B (celui de AES) · Galois tables GF(2^8), polynomial 0x11B (AES's)
# (2 n'est pas générateur pour ce polynôme ; 3 l'est) · (2 is no generator for this polynomial; 3 is)
_EXP = [0] * 510
_LOG = [0] * 256
_x = 1
for _i in range(255):
    _EXP[_i] = _x
    _LOG[_x] = _i
    _x = (_x ^ ((_x << 1) ^ (0x11B if _x & 0x80 else 0))) & 0xFF   # multiplier par 3 · multiply by 3
for _i in range(255, 510):
    _EXP[_i] = _EXP[_i - 255]


def _mul(a: int, b: int) -> int:
    return 0 if a == 0 or b == 0 else _EXP[_LOG[a] + _LOG[b]]


def _div(a: int, b: int) -> int:
    return 0 if a == 0 else _EXP[(_LOG[a] - _LOG[b]) % 255]


def _poly_at(coeffs: list[int], x: int) -> int:
    y = 0
    for c in reversed(coeffs):
        y = _mul(y, x) ^ c
    return y


def escrow(seed: bytes, n: int = 3, k: int = 2, rng=None) -> list[str]:
    """Partage la graine en n morceaux, k nécessaires · splits the seed into n shares, k needed."""
    if not 1 < k <= n <= 255:
        raise IdentityError("escrow: 1 < k <= n <= 255 required · il faut 1 < k <= n <= 255")
    if len(seed) != 32:
        raise IdentityError("escrow: the seed must be 32 bytes · la graine doit faire 32 octets")
    rng = rng or _secrets.token_bytes
    shares = [bytearray() for _ in range(n)]
    for b in seed:
        coeffs = [b] + list(rng(k - 1))
        for i in range(1, n + 1):
            shares[i - 1].append(_poly_at(coeffs, i))
    return ["TRIADE-ESCROW-1; k=%d; n=%d; i=%d; s=%s" % (k, n, i + 1, bytes(s).hex()) for i, s in enumerate(shares)]


def parse_share(text: str) -> dict:
    m = re.fullmatch(r"\s*TRIADE-ESCROW-1; k=(\d+); n=(\d+); i=(\d+); s=([0-9a-f]{64})\s*", text)
    if not m:
        raise IdentityError("escrow: malformed share · morceau mal formé")
    k, n, i = int(m.group(1)), int(m.group(2)), int(m.group(3))
    if not (1 < k <= n <= 255 and 1 <= i <= n):
        raise IdentityError("escrow: inconsistent share · morceau incohérent")
    return {"k": k, "n": n, "i": i, "s": bytes.fromhex(m.group(4))}


def reconstruct(shares: list) -> bytes:
    """Reconstruit la graine de k morceaux ; k−1 morceaux lèvent une erreur · rebuilds the seed from k shares; k−1 shares raise."""
    parsed = [parse_share(s) if isinstance(s, str) else s for s in shares]
    if not parsed:
        raise IdentityError("escrow: no share · aucun morceau")
    k, n = parsed[0]["k"], parsed[0]["n"]
    if any(p["k"] != k or p["n"] != n for p in parsed) or len({p["i"] for p in parsed}) != len(parsed):
        raise IdentityError("escrow: shares of different escrows · morceaux de séquestres distincts")
    if len(parsed) < k:
        raise IdentityError("escrow: %d share(s), %d needed · %d morceau(x), %d requis" % (len(parsed), k, len(parsed), k))
    parsed = parsed[:k]
    seed = bytearray(32)
    for b in range(32):
        # interpolation de Lagrange en x = 0 · Lagrange interpolation at x = 0
        acc = 0
        for j, pj in enumerate(parsed):
            num, den = 1, 1
            for m, pm in enumerate(parsed):
                if m == j:
                    continue
                num = _mul(num, pm["i"])
                den = _mul(den, pj["i"] ^ pm["i"])
            acc ^= _mul(pj["s"][b], _div(num, den))
        seed[b] = acc
    return bytes(seed)


# ------------------------------------------------------------------ le domicile · the home
ROTATION_FILE = "ROTATION"


def write_rotation(home: str, doc: dict, journal: Journal | None = None) -> str:
    """Écrit la déclaration de rotation sous keys/ROTATION (0600) et, si un journal est donné, l'entrée `identity.rotation` · writes the rotation statement under keys/ROTATION (0600) and, given a journal, the entry `identity.rotation`."""
    path = os.path.join(home, "keys", ROTATION_FILE)
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    Journal._write_private(path, (json.dumps(doc, indent=1, sort_keys=True) + "\n").encode("utf-8"))
    if journal is not None:
        journal.append("identity.rotation", {"from": doc["from"], "to": doc.get("to"), "issued": doc.get("issued"), "hash": statement_hash(doc)}, stream="system")
    return path


def read_rotation(home: str) -> dict | None:
    path = os.path.join(home, "keys", ROTATION_FILE)
    if not os.path.exists(path):
        return None
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def status(home: str) -> dict:
    """La posture d'identité d'un domicile, lue sans secret · a home's identity posture, read without a secret."""
    j = Journal(home)
    pub = j.public_key()
    rot = read_rotation(home)
    out = {"home": os.path.abspath(home), "public_key": pub.hex() if pub else None, "signing_key_present": j.has_private_key(),
           "rotated": rot is not None, "rotation": verify_statement(rot, pub.hex() if (rot and pub) else None) if rot else None}
    return out
