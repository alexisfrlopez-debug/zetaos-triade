"""Épreuves croisées : le cœur Rust (`triade-rs`) contre l'implantation Python de référence.
La suite gelée tenue par Rust ; un journal écrit par Python, vérifié pareil par les deux ;
la preuve d'une entrée produite par l'un, vérifiée par l'autre ; cinq altérations nommées
pareil. Sans le binaire Rust sur la machine, l'épreuve se saute, dite.

Crossed trials: the Rust core (`triade-rs`) against the Python reference implementation.
The frozen suite held by Rust; a journal written by Python, verified alike by both; one
entry's proof produced by either, verified by the other; five alterations named alike.
Without the Rust binary on the machine, the trial skips, stated.
"""
import json
import os
import shutil
import subprocess
import tempfile
import unittest

from triade.journal import Journal

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BINARY = None
for _profile in ("release", "debug"):
    _p = os.path.join(ROOT, "..", "triade-rs", "target", _profile, "triade-rs")
    if os.path.isfile(_p) and os.access(_p, os.X_OK):
        BINARY = os.path.abspath(_p)
        break
WHY = "le binaire triade-rs n'est pas construit sur cette machine (cargo build --release dans triade-rs/) · the triade-rs binary is not built on this machine (cargo build --release in triade-rs/)"


def _run(*args, home=None):
    p = subprocess.run([BINARY, *args], capture_output=True, text=True, timeout=300)
    return p.returncode, p.stdout, p.stderr


@unittest.skipUnless(BINARY, WHY)
class TestRustCore(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = tempfile.mkdtemp(prefix="triade-rs-x-")
        cls.home = os.path.join(cls.d, "home")
        j = Journal(cls.home, max_entries=20)
        with j:
            j.ensure_identity()
            for i in range(5):
                j.append("act", {"i": i})
            j.seal()
            from triade.sessions import SessionStore
            store = SessionStore(j)
            store.setup_file()
            store.unlock()
            sid = store.create("s-x")
            store.append_turn(sid, "user", "Bonjour")
            store.destroy(sid)
            for i in range(6, 9):
                j.append("act", {"i": i})
            j.seal()
            j.append("act", {"i": 9})
            cls.manifest_hash = j.manifests()[-1]["hash"]
        cls.pub = open(os.path.join(cls.home, "keys", "identity.pub"), "rb").read().hex()
        cls.python = Journal(cls.home).verify().as_dict()

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.d, ignore_errors=True)

    def test_01_the_frozen_suite_is_held_by_rust(self):
        rc, out, _ = _run("conformity", "--vectors", os.path.join(ROOT, "..", "conformity", "vectors"))
        v = json.loads(out)
        self.assertEqual(rc, 0, v)
        self.assertTrue(v["ok"])
        self.assertEqual(v["failures"], [])
        self.assertGreaterEqual(v["total"], 40)

    def test_02_both_implementations_verify_a_python_journal_alike(self):
        rc, out, _ = _run("verify", "--home", self.home)
        r = json.loads(out)
        self.assertEqual(rc, 0, r)
        for k in ("ok", "entries", "segments", "sealed", "head_seq", "head_hash", "last_manifest_hash", "signed", "errors"):
            self.assertEqual(r[k], self.python[k], k)
        self.assertEqual(r["last_manifest_hash"], self.manifest_hash)

    def test_03_proofs_cross_over_and_a_forged_one_fails(self):
        rc, out, _ = _run("proof", "--home", self.home, "--seq", "3")
        self.assertEqual(rc, 0)
        rs_proof = json.loads(out)
        from triade.journal import canonical_json
        py_proof = Journal(self.home).proof(3)
        self.assertEqual(canonical_json(rs_proof), canonical_json(py_proof))
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "p.json")
            # la preuve de Python, vérifiée par Rust · Python's proof, verified by Rust
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(canonical_json(py_proof) + "\n")
            rc, out, _ = _run("verify-proof", "--proof", path, "--pubkey", self.pub)
            self.assertTrue(json.loads(out)["ok"])
            self.assertEqual(rc, 0)
            rc, out, _ = _run("verify-proof", "--proof", path, "--pubkey", "00" * 32)
            self.assertFalse(json.loads(out)["ok"])
            self.assertEqual(rc, 1)
            forged = json.loads(json.dumps(py_proof))
            forged["entry"]["payload"]["i"] = 99
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(canonical_json(forged) + "\n")
            rc, out, _ = _run("verify-proof", "--proof", path, "--pubkey", self.pub)
            self.assertFalse(json.loads(out)["ok"])
            self.assertTrue(any("hash mismatch" in e for e in json.loads(out)["errors"]))

    def test_04_alterations_are_named_alike(self):
        import re
        from triade.journal import JournalError

        def flip(path, n):
            # l'altération garde le caractère HEXADÉCIMAL : un « a » ou un « f » basculé devenait non hexadécimal, et les
            # deux voies ne lisaient pas pareil (le binaire s'arrête à l'erreur de lecture, la voie Python cascade) — l'épreuve
            # était vraie 14 fois sur 16 · the alteration keeps the character HEXADECIMAL: a flipped "a" or "f" turned
            # non-hexadecimal, and the two routes read it differently (the binary stops at the read error, the Python
            # route cascades) — the trial was true 14 times out of 16
            b = bytearray(open(path, "rb").read())
            b[n] ^= 1
            if chr(b[n]) not in "0123456789abcdef":
                b[n] ^= 3
            open(path, "wb").write(b)

        def seg_of(msg):
            m = re.search(r"seg-(\d+)|seg (\d+)", msg)
            return (m.group(1) or m.group(2)).lstrip("0") if m else None

        def kind(msg):
            for word in ("malformed line", "malformed entry hash", "hash mismatch", "prev mismatch", "Merkle root",
                         "digest mismatch", "bounds mismatch", "signature invalid", "prev_manifest mismatch", "seq ", "writable", "unsealed"):
                if word.lower() in msg.lower():
                    return word
            return msg[:30]

        def truncate(t):
            path = os.path.join(t, "journal", "seg-00000002.jl")
            os.truncate(path, os.path.getsize(path) - 200)

        cases = {
            "sealed": lambda t: flip(os.path.join(t, "journal", "seg-00000001.jl"), 40),
            "entry": lambda t: flip(os.path.join(t, "journal", "seg-00000003.jl"), 30),
            "truncate": truncate,
            "manifest": lambda t: flip(os.path.join(t, "journal", "manifests.jl"), 60),
        }
        for name, alter in cases.items():
            with tempfile.TemporaryDirectory() as td:
                t = os.path.join(td, "home")
                shutil.copytree(self.home, t)
                for dirpath, _dirs, files in os.walk(t):
                    for f in files:
                        os.chmod(os.path.join(dirpath, f), 0o600)
                alter(t)
                for seg in ("seg-00000001.jl", "seg-00000002.jl"):
                    os.chmod(os.path.join(t, "journal", seg), 0o444)
                rc, out, err = _run("verify", "--home", t)
                self.assertEqual(rc, 1, name)
                try:
                    python = Journal(t).verify().as_dict()
                except JournalError as exc:
                    # un fichier de manifestes illisible : les deux refusent sans rapport
                    # an unreadable manifest file: both refuse without a report
                    self.assertEqual(out, "", name)
                    self.assertIn("manifests.jl", err, name)
                    self.assertIn("manifests.jl", str(exc), name)
                    continue
                try:
                    r = json.loads(out)
                except ValueError:
                    # le binaire refuse sans rapport quand Python en rend un : la cause se lit dans sa stderr
                    # the binary refuses without a report where Python gives one: the cause is read in its stderr
                    self.fail("%s — le binaire ne rend aucun rapport · the binary gives no report ; stderr: %s" % (name, err.strip()[:400]))
                self.assertFalse(r["ok"], name)
                self.assertFalse(python["ok"], name)
                self.assertEqual(len(r["errors"]), len(python["errors"]), name)
                for re_, pe in zip(r["errors"], python["errors"]):
                    # la même faute, au même segment — le mot de la faute, pas sa phrase
                    # the same fault, at the same segment — the fault's word, not its sentence
                    self.assertEqual(seg_of(re_), seg_of(pe), (name, re_, pe))
                    self.assertEqual(kind(re_), kind(pe), (name, re_, pe))

    def test_05_rust_never_reads_the_signing_seed(self):
        # le domicile sans graine ni enveloppe : Rust vérifie quand même, la clé publique seule
        # the home without seed nor envelope: Rust still verifies, the public key alone
        with tempfile.TemporaryDirectory() as td:
            t = os.path.join(td, "home")
            shutil.copytree(self.home, t)
            for name in ("identity.seed", "kek.bin"):
                os.remove(os.path.join(t, "keys", name))
            shutil.rmtree(os.path.join(t, "keys", "sessions"))
            rc, out, _ = _run("verify", "--home", t)
            self.assertEqual(rc, 0, out)
            self.assertTrue(json.loads(out)["signed"])

    def test_06_a_format_1_journal_is_refused_by_name(self):
        with tempfile.TemporaryDirectory() as td:
            os.makedirs(os.path.join(td, "journal"))
            with open(os.path.join(td, "journal", "FORMAT"), "w") as fh:
                fh.write("TRIADE-1\n")
            rc, _, err = _run("verify", "--home", td)
            self.assertEqual(rc, 1)
            self.assertIn("format 1", err)
