"""Les épreuves de la continuité d'identité — déclaration de rotation, séquestre à seuil, révocation · the trials of identity continuity — rotation statement, threshold escrow, revocation.

FR — Une clef d'identité ne se remplace pas en silence : la clef signe, de son vivant, une déclaration nommant sa
successeur ; la graine est séquestrée en trois morceaux dont deux reconstruisent la clef ; un tiers vérifie la
déclaration et son ancre sans aucun secret. Chaque faute (déclaration retouchée, signataire autre, morceau manquant,
morceaux mélangés, séquestre dans le domicile, restauration d'une autre clef) est refusée nommément.
EN — An identity key is not replaced silently: the key signs, while it lives, a statement naming its successor; the
seed is escrowed in three shares of which two rebuild the key; a third party verifies the statement and its anchor
with no secret at all. Every fault (tampered statement, another signer, missing share, mixed shares, escrow inside
the home, restoration of another key) is refused by name.
"""
import json
import os
import shutil
import tempfile
import unittest

from triade import cli, crypto, identity
from triade.journal import Journal

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class _Rng:
    """Un générateur déterministe : l'épreuve doit être reproductible · a deterministic generator: the trial must be reproducible."""

    def __init__(self):
        self.s = bytes((i * 61 + 7) & 0xFF for i in range(8192))
        self.p = 0

    def __call__(self, n):
        out = self.s[self.p:self.p + n]
        self.p += n
        return out


def _home(path: str) -> Journal:
    j = Journal(path, fsync="never")
    with j:
        j.ensure_identity()
        j.append("system.born", {"note": "identity trial"})
    return j


class IdentityTrials(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="triale-identity-")
        cls.seed = bytes(range(32))

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def shares(self):
        return identity.escrow(self.seed, 3, 2, rng=_Rng())

    # ---- le séquestre · the escrow
    def test_escrow_rebuilds_the_seed_from_any_two_shares(self):
        sh = self.shares()
        self.assertEqual(len(sh), 3)
        self.assertEqual(identity.reconstruct([sh[0], sh[1]]), self.seed)
        self.assertEqual(identity.reconstruct([sh[0], sh[2]]), self.seed)
        self.assertEqual(identity.reconstruct([sh[1], sh[2]]), self.seed)
        self.assertEqual(identity.reconstruct(sh), self.seed)

    def test_one_share_is_refused_and_reveals_no_byte_of_the_seed(self):
        sh = self.shares()
        with self.assertRaises(identity.IdentityError):
            identity.reconstruct([sh[0]])
        for s in sh:
            self.assertNotEqual(bytes.fromhex(identity.parse_share(s)["s"].hex()), self.seed)
            self.assertNotIn(self.seed.hex()[:16], s)

    def test_shares_of_two_escrows_rebuild_another_key(self):
        """Le mélange n'est pas une erreur de lecture : il reconstruit une AUTRE clef — la clef publiée le détecte · mixing is no reading error: it rebuilds ANOTHER key — the published key detects it."""
        other = identity.escrow(self.seed, 3, 2, rng=_Rng())
        other = identity.escrow(bytes(32), 3, 2, rng=_Rng())
        rebuilt = identity.reconstruct([self.shares()[0], other[1]])
        self.assertNotEqual(rebuilt, self.seed)

    def test_malformed_or_inconsistent_share_is_refused(self):
        for bad in ("", "TRIADE-ESCROW-1; k=2; n=3; i=1; s=00", "TRIADE-ESCROW-1; k=1; n=3; i=1; s=" + "00" * 32,
                    "TRIADE-ESCROW-1; k=2; n=3; i=4; s=" + "00" * 32, "TRIADE-ESCROW-2; k=2; n=3; i=1; s=" + "00" * 32):
            with self.assertRaises(identity.IdentityError):
                identity.parse_share(bad)
        with self.assertRaises(identity.IdentityError):
            identity.escrow(self.seed, 3, 1)
        with self.assertRaises(identity.IdentityError):
            identity.escrow(b"short", 3, 2)

    # ---- la déclaration · the statement
    def statement(self, to=None):
        sk = crypto.random_bytes(32)
        return sk, identity.sign_statement(identity.make_statement("zetaos", crypto.ed25519_publickey(sk), to, "2026-12-30T12:00:00Z"), sk)

    def test_statement_verifies_without_any_secret(self):
        sk, doc = self.statement()
        res = identity.verify_statement(json.loads(json.dumps(doc)), crypto.ed25519_publickey(sk).hex())
        self.assertTrue(res["ok"], res["errors"])
        self.assertIsNone(res["to"])
        self.assertEqual(res["hash"], identity.statement_hash(doc))

    def test_tampered_statement_is_refused_by_name(self):
        sk, doc = self.statement(crypto.ed25519_publickey(crypto.random_bytes(32)))
        for key, value in (("to", crypto.ed25519_publickey(crypto.random_bytes(32)).hex()), ("rule", "a key may be replaced silently"),
                           ("issued", "2027-01-01T00:00:00Z"), ("project", "other")):
            bad = json.loads(json.dumps(doc))
            bad[key] = value
            res = identity.verify_statement(bad)
            self.assertFalse(res["ok"], key)
            self.assertTrue(any("signature" in e for e in res["errors"]), key)

    def test_another_signer_or_expected_key_is_refused(self):
        sk, doc = self.statement()
        other = crypto.ed25519_publickey(crypto.random_bytes(32))
        self.assertFalse(identity.verify_statement(doc, other.hex())["ok"])
        forged = dict(doc)
        forged["from"] = other.hex()
        self.assertFalse(identity.verify_statement(forged)["ok"])
        with self.assertRaises(identity.IdentityError):
            identity.sign_statement(identity.make_statement("zetaos", other, None, "2026-12-30T12:00:00Z"), sk)

    # ---- le domicile : révocation, restauration · the home: revocation, restoration
    def test_revoke_writes_the_statement_and_the_journal_entry(self):
        home = os.path.join(self.tmp, "old")
        j = _home(home)
        new_pub = crypto.ed25519_publickey(crypto.random_bytes(32))
        doc = identity.sign_statement(identity.make_statement("zetaos", j.public_key(), new_pub, "2026-12-30T12:00:00Z"), j._seed)
        identity.write_rotation(home, doc, journal=j)
        st = identity.status(home)
        self.assertTrue(st["rotated"])
        self.assertTrue(st["rotation"]["ok"])
        self.assertEqual(st["rotation"]["to"], new_pub.hex())
        self.assertTrue(Journal(home).verify().ok)
        types = [e["type"] for e in Journal(home).iter_entries()]
        self.assertIn("identity.rotation", types)

    def test_rotation_told_end_to_end_to_a_third_party(self):
        """Révoquer l'ancienne clef, publier la nouvelle, faire vérifier par un tiers · revoke the old key, publish the new, have a third party verify."""
        old = os.path.join(self.tmp, "rotation-old")
        j = _home(old)
        # le séquestre, hors du domicile · the escrow, outside the home
        esc = os.path.join(self.tmp, "escrow")
        self.assertEqual(cli.main(["--home", old, "identity", "escrow", "--out-dir", esc]), 0)
        shares = sorted(os.listdir(esc))
        self.assertEqual(len(shares), 3)
        # le séquestre dans le domicile est refusé · the escrow inside the home is refused
        self.assertNotEqual(cli.main(["--home", old, "identity", "escrow", "--out-dir", os.path.join(old, "esc")]), 0)
        # la nouvelle identité · the new identity
        new = os.path.join(self.tmp, "rotation-new")
        jn = _home(new)
        new_pub = jn.public_key()
        # l'ancienne clef nomme sa successeur, se révoque · the old key names its successor, revokes itself
        out = os.path.join(self.tmp, "statement.json")
        self.assertEqual(cli.main(["--home", old, "identity", "statement", "--project", "zetaos", "--to", new_pub.hex(), "--out", out]), 0)
        self.assertEqual(cli.main(["--home", old, "identity", "revoke", "--project", "zetaos", "--to", new_pub.hex()]), 0)
        self.assertTrue(identity.status(old)["rotation"]["ok"])
        # le tiers : la déclaration seule, la clef publique attendue, aucun secret · the third party: the statement alone, the expected public key, no secret
        self.assertEqual(cli.main(["identity", "verify", out, "--expect-from", j.public_key().hex()]), 0)
        with open(out, encoding="utf-8") as fh:
            doc = json.load(fh)
        res = identity.verify_statement(doc, j.public_key().hex())
        self.assertTrue(res["ok"])
        self.assertEqual(res["to"], new_pub.hex())
        self.assertEqual(Journal(new).public_key().hex(), res["to"])
        # un tiers qui attend une autre clef signataire refuse · a third party expecting another signer key refuses
        self.assertNotEqual(cli.main(["identity", "verify", out, "--expect-from", new_pub.hex()]), 0)

    def test_restore_rebuilds_the_lost_home_key_from_two_shares(self):
        """L'atelier recycle emporte le domicile : deux morceaux rendent la clef · a recycled workshop takes the home: two shares give the key back."""
        home = os.path.join(self.tmp, "lost")
        j = _home(home)
        esc = os.path.join(self.tmp, "escrow-lost")
        self.assertEqual(cli.main(["--home", home, "identity", "escrow", "--out-dir", esc]), 0)
        seed = j._seed
        shutil.copy(os.path.join(home, "keys", "identity.pub"), os.path.join(self.tmp, "identity.pub.copy"))
        shutil.rmtree(home)
        Journal(home)   # un domicile neuf, sans clef · a fresh home, without a key
        shutil.copy(os.path.join(self.tmp, "identity.pub.copy"), os.path.join(home, "keys", "identity.pub"))
        files = sorted(os.path.join(esc, f) for f in os.listdir(esc))[:2]
        self.assertEqual(cli.main(["--home", home, "identity", "restore"] + files), 0)
        restored = Journal(home)
        self.assertTrue(restored.has_private_key())
        self.assertEqual(restored._seed, seed)
        self.assertEqual(restored.public_key(), crypto.ed25519_publickey(seed))

    def test_restore_refuses_shares_of_another_escrow(self):
        home = os.path.join(self.tmp, "wrong-shares")
        j = _home(home)
        other = os.path.join(self.tmp, "escrow-other")
        self.assertEqual(cli.main(["--home", os.path.join(self.tmp, "other-home") if _home(os.path.join(self.tmp, "other-home")) else "", "identity", "escrow", "--out-dir", other]), 0)
        files = sorted(os.path.join(other, f) for f in os.listdir(other))[:2]
        self.assertNotEqual(cli.main(["--home", home, "identity", "restore"] + files), 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
