"""La suite de conformité du format 2 — l'oracle partagé des implantations du cœur TRIADE.

    python3 conformity/run.py                     (depuis la racine du dépôt · from the repository root)

FR — Le format 2 est GELÉ (30/12/2026) : ces vecteurs sont le juge de paix. Toute implantation
du cœur — Python de référence, Rust de la branche agents, toute implantation tierce — doit
reproduire ces sorties octet pour octet et refuser ce qui est marqué refusé. Les vecteurs sont
figés : les régénérer ou les modifier serait trahir le gel ; une évolution du format donnera le
format 3 et une suite neuve. Une implantation qui échoue ici n'est pas une implantation du
format 2.

EN — Format 2 is FROZEN (30/12/2026): these vectors are the arbiter. Any implementation of the
core — the reference Python, the agents branch's Rust, any third-party one — must reproduce
these outputs byte for byte and refuse what is marked refused. The vectors are frozen:
regenerating or editing them would betray the freeze; an evolution of the format will yield
format 3 and a fresh suite. An implementation that fails here is not an implementation of
format 2.
"""
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "triade"))

from triade import crypto                    # noqa: E402
from triade.journal import PayloadError, canonical_json, entry_hash  # noqa: E402
from triade.merkle import inclusion_proof, root_of, verify_proof    # noqa: E402

VEC = os.path.join(ROOT, "conformity", "vectors")


def load(name):
    with open(os.path.join(VEC, name), encoding="utf-8") as fh:
        return json.load(fh)


def check_crypto(fail):
    v = load("crypto.json")
    for c in v["ed25519"]:
        seed, msg, sig = bytes.fromhex(c["seed_hex"]), bytes.fromhex(c["msg_hex"]), bytes.fromhex(c["sig_hex"])
        pub = bytes.fromhex(c["pub_hex"])
        if crypto.ed25519_publickey(seed) != pub:
            fail.append("ed25519 %s : clé publique · public key" % c["name"])
        if crypto.ed25519_sign(seed, msg) != sig:
            fail.append("ed25519 %s : signature" % c["name"])
        if not crypto.ed25519_verify(pub, msg, sig):
            fail.append("ed25519 %s : vérification · verification" % c["name"])
    a = v["aead"]
    out = crypto.aead_encrypt(bytes.fromhex(a["key_hex"]), bytes.fromhex(a["nonce_hex"]),
                              bytes.fromhex(a["plain_hex"]), bytes.fromhex(a["aad_hex"]))
    if out.hex() != a["cipher_and_tag_hex"]:
        fail.append("aead %s : chiffre ou étiquette · cipher or tag" % a["name"])
    if crypto.aead_decrypt(bytes.fromhex(a["key_hex"]), bytes.fromhex(a["nonce_hex"]), out,
                           bytes.fromhex(a["aad_hex"])) != bytes.fromhex(a["plain_hex"]):
        fail.append("aead %s : déchiffrement · decryption" % a["name"])
    for c in v["hkdf"]:
        okm = crypto.hkdf_sha256(bytes.fromhex(c["ikm_hex"]), bytes.fromhex(c["salt_hex"]),
                                 bytes.fromhex(c["info_hex"]), c["length"])
        if okm.hex() != c["okm_hex"]:
            fail.append("hkdf %s" % c["name"])


def check_jcs(fail):
    for c in load("jcs.json")["cases"]:
        if "refuse" in c:
            try:
                canonical_json(c["input"])
                fail.append("jcs %s : accepté à tort · wrongly accepted" % c["name"])
            except PayloadError:
                pass
        elif canonical_json(c["input"]) != c["canonical"]:
            fail.append("jcs %s : forme canonique divergente · diverging canonical form" % c["name"])


def check_domain_hash(fail):
    for c in load("domain-hash.json")["cases"]:
        data = bytes.fromhex(c["data_hex"]) if "data_hex" in c else c["data_utf8"].encode("utf-8")
        if crypto.domain_hash(c["tag"], data).hex() != c["sha256_hex"]:
            fail.append("domaine · domain %s" % c["tag"])


def check_merkle(fail):
    for c in load("merkle.json")["cases"]:
        leaves, root, p = c["leaves"], c["root"], c["proof"]
        if root_of(leaves).hex() != root:
            fail.append("merkle %s : racine · root" % c["name"])
        if inclusion_proof(leaves, p["index"]) != p["path"]:
            fail.append("merkle %s : chemin d'inclusion · inclusion path" % c["name"])
        if not verify_proof(leaves[p["index"]], p["path"], root):
            fail.append("merkle %s : preuve rejetée à tort · proof wrongly rejected" % c["name"])


def check_chain(fail):
    v = load("chain.json")
    prev = v["genesis_prev"]
    for e in v["entries"]:
        if e["prev"] != prev:
            fail.append("chaîne · chain seq %d : prev" % e["body"]["seq"])
        if entry_hash(e["prev"], e["body"]) != e["hash"]:
            fail.append("chaîne · chain seq %d : hachage · hash" % e["body"]["seq"])
        prev = e["hash"]


def check_adversarial(fail):
    """Les vecteurs adversariaux — écrits indépendamment de la référence, hors du gel · the adversarial vectors — written independently of the reference, outside the freeze."""
    path = os.path.join(ROOT, "conformity", "adversarial", "vectors.json")
    if not os.path.exists(path):
        fail.append("adversarial : vecteurs absents · vectors missing")
        return
    with open(path, encoding="utf-8") as fh:
        v = json.load(fh)
    for c in v["jcs"]:
        label = "adversarial jcs %s" % c["name"][:50]
        if "refuse" in c:
            try:
                canonical_json(c["input"])
                fail.append("%s : accepté à tort · wrongly accepted" % label)
            except PayloadError:
                pass
        elif canonical_json(c["input"]) != c["canonical"]:
            fail.append("%s : forme canonique divergente · diverging canonical form" % label)
    for c in v["merkle"]:
        got = verify_proof(c["leaf"], c["path"], c["root"])
        if got != (c["expect"] == "verify"):
            fail.append("adversarial merkle %s : %s attendu, %s · expected %s, got %s" % (c["name"][:50], c["expect"], "verify" if got else "refuse", c["expect"], "verify" if got else "refuse"))


def run() -> list:
    fail = []
    check_adversarial(fail)
    check_crypto(fail)
    check_jcs(fail)
    check_domain_hash(fail)
    check_merkle(fail)
    check_chain(fail)
    return fail


if __name__ == "__main__":
    failures = run()
    if failures:
        print("CONFORMITÉ · CONFORMITY: %d échecs · failures" % len(failures))
        for f in failures:
            print("  -", f)
        sys.exit(1)
    print("conformité tenue : primitives, JSON canonique, domaines, Merkle, chaînage · conformity held: primitives, canonical JSON, domains, Merkle, chaining")
    sys.exit(0)
