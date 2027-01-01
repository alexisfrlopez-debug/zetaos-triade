"""Le SDK TypeScript, éprouvé depuis la référence · the TypeScript SDK, tried from the reference.

Le cœur est piloté par `node` ; sans `node` sur la machine, ou sans le SDK, l'épreuve se saute et se dit. · The core is driven
through `node`; without `node` on the machine, or without the SDK, the trial skips and says so.
"""
import json
import os
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SDK = os.path.join(ROOT, "sdk", "typescript", "triade-sdk.mjs")
NODE = shutil.which("node")

PREMIERE_PREUVE = """
const t = await Triade.init(%r, { allowEphemeral: true });
const e = await t.append("agent.act", { tool: "search", ok: true });
await t.seal();
const pk = await t.publicKey();
const ok = await Triade.verifyProof(await t.proof(e.seq), pk);
const refused = await Triade.verifyProof(await t.proof(e.seq), "00".repeat(32));
console.log(JSON.stringify({ seq: e.seq, verified: await t.verify(), head: await t.head(), pkLen: pk.length, ok, refused }));
"""

REFUS = """
const t = new Triade(%r);
let code = null;
try { await t.verify(); } catch (e) { code = e instanceof TriadeError ? e.code : "not a TriadeError"; }
console.log(JSON.stringify({ code }));
"""


@unittest.skipUnless(NODE and os.path.exists(SDK), "node absent, ou le SDK TypeScript absent · no node, or no TypeScript SDK")
class TypeScriptSdkTrials(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="triade-sdk-ts-")
        self.home = os.path.join(self.tmp, "home")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_js(self, script):
        env = dict(os.environ, TRIADE_PYTHON=os.environ.get("TRIADE_PYTHON", "python3"), PYTHONPATH=os.path.join(ROOT, "triade"))
        r = subprocess.run([NODE, "--input-type=module", "-e", 'import { Triade, TriadeError } from "file://%s"; %s' % (SDK, script)],
                           capture_output=True, text=True, env=env, timeout=120)
        self.assertEqual(r.returncode, 0, r.stderr)
        return json.loads(r.stdout.strip().splitlines()[-1])

    def test_first_proof_verified_by_a_third_party(self):
        out = self.run_js(PREMIERE_PREUVE % self.home)
        # sous --allow-ephemeral, la naissance consigne aussi l'hypothèse d'éphémère : la genèse, l'hypothèse, l'entrée
        # under --allow-ephemeral the birth also records the ephemeral assumption: the genesis, the assumption, the entry
        self.assertGreaterEqual(out["seq"], 2)
        self.assertTrue(out["verified"])
        self.assertEqual(out["head"]["seq"], out["seq"])   # sceller écrit un manifeste, non une entrée · sealing writes a manifest, not an entry
        self.assertEqual(out["pkLen"], 64)
        self.assertTrue(out["ok"])
        self.assertFalse(out["refused"])

    def test_refusal_carries_the_core_s_code(self):
        out = self.run_js(REFUS % self.home)   # un domicile jamais fondé se refuse · a never founded home refuses
        self.assertIsInstance(out["code"], int)
        self.assertNotEqual(out["code"], 0)


if __name__ == "__main__":
    unittest.main()
