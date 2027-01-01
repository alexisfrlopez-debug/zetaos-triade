"""Le SDK Python, éprouvé sur les deux voies · the Python SDK, tried on both routes."""
import json
import os
import tempfile
import unittest

from triade.sdk import KeyDestroyed, Triade


class SdkTrials(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="triade-sdk-")
        self.home = os.path.join(self.tmp, "home")

    def tearDown(self):
        for root, _, fs in os.walk(self.tmp):
            for f in fs:
                try:
                    os.chmod(os.path.join(root, f), 0o600)
                except OSError:
                    pass
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_init_append_seal_verify(self):
        with Triade.init(self.home) as t:
            e = t.append("agent.act", {"tool": "search", "ok": True})
            self.assertEqual(e["seq"], 2)   # la genèse d'identité, puis l'entrée · the identity genesis, then the entry
            self.assertTrue(t.seal())
            self.assertTrue(t.verify())
            self.assertEqual(t.head()["seq"], 2)
            self.assertEqual(t.status()["format"], 2)

    def test_proof_verified_by_a_third_party(self):
        with Triade.init(self.home) as t:
            e = t.append("agent.act", {"n": 1})
            t.seal()   # une preuve n'existe que dans un segment scellé · a proof exists only in a sealed segment
            proof = json.loads(json.dumps(t.proof(e["seq"])))   # la preuve voyage en JSON · the proof travels as JSON
            pk = t.public_key()
        self.assertEqual(len(pk), 64)
        self.assertTrue(Triade.verify_proof(proof, pk))
        self.assertFalse(Triade.verify_proof(proof, "00" * 32))   # une autre clé refuse · another key refuses

    def test_reopen_keeps_the_key(self):
        with Triade.init(self.home) as t:
            pk = t.public_key()
            t.append("agent.act", {"n": 1})
        with Triade(self.home) as t:
            self.assertEqual(t.public_key(), pk)
            self.assertTrue(t.verify())
            e = t.append("agent.act", {"n": 2})
            self.assertEqual(e["seq"], 3)

    def test_session_erased_by_key_destruction(self):
        with Triade.init(self.home) as t:
            sid = t.session_create(title="demo")
            t.session_turn(sid, "user", "hello")
            t.session_turn(sid, "assistant", "hi")
            self.assertEqual(len(t.session_resume(sid)["turns"]), 2)
            self.assertTrue(t.verify())
            t.session_destroy(sid)
            with self.assertRaises(KeyDestroyed):
                t.session_resume(sid)
            self.assertTrue(t.verify())   # le journal se vérifie encore · the journal still verifies
            # la session détruite demeure listée, sa clé dite « destroyed » — le certificat vit au journal · the destroyed session stays listed, its key said "destroyed" — the certificate lives in the journal
            self.assertEqual(t.session_list()[0]["key"], "destroyed")

    def test_checkpoint_and_list(self):
        with Triade.init(self.home) as t:
            sid = t.session_create(title="state")
            t.session_checkpoint(sid, {"step": 1})
            self.assertEqual(t.session_list()[0]["sid"], sid)


if __name__ == "__main__":
    unittest.main()
