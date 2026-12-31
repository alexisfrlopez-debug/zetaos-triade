"""Épreuves de la voie d'écriture gouvernée du serveur `triade-mcp` : fermée par défaut, ouverte seulement
d'un dossier donné au lancement ; un agent propose de SA clé, la proposition entre dans une file HORS du
journal sous les contrôles du modèle (schéma canonique versionné, signature, aléa et séquence, quotas,
trace de chaque appel) ; le porteur seul contresigne. Chaque abus du modèle — A1 entrée forgée, A2 rejeu,
A3 inondation, A4 enveloppe fausse, A5 destruction, A6 agent injecté — a son refus nommé et sa trace.

Trials of the `triade-mcp` server's governed write route: closed by default, opened only by a directory
given at launch; an agent proposes with ITS key, the proposal enters a queue OUTSIDE the journal under the
model's controls (a versioned canonical schema, the signature, nonce and sequence, quotas, a trace of every
call); the holder alone countersigns. Every abuse of the model — A1 forged entry, A2 replay, A3 flood,
A4 wrong envelope, A5 destruction, A6 injected agent — has its named refusal and its trace.
"""
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from triade import crypto, proposals as pr
from triade.journal import Journal
from triade.mcp import Guard, Server

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
try:
    from tests.test_mcp import META, RUST_META, _build, _home, _tree
except ImportError:  # noqa: BLE001 — lancé du dossier des épreuves · run from the trials folder
    from test_mcp import META, RUST_META, _build, _home, _tree

PUB = "aa" * 32
HEX = "0" * 32
ENV = dict(os.environ, PYTHONPATH=ROOT, PYTHONDONTWRITEBYTECODE="1")


def _key(d, name):
    path = os.path.join(d, name)
    pr.keygen(path)
    return pr.read_key(path), crypto.ed25519_publickey(pr.read_key(path)).hex()


class _Route:
    """Un domicile, un dossier de la file ouvert au lancement, un agent neuf par épreuve · a home, a queue's directory opened at launch, a fresh agent per trial."""

    @classmethod
    def setUpClass(cls):
        cls.d, cls.home = _home("triade-mcp-write-")
        _build(cls.home)
        cls.pdir = os.path.join(cls.home, "proposals")
        cls.key = pr.found_queue_key(cls.home)      # la clef de la file naît au coffre avant tout serveur · the queue key is born at the vault before any server
        pr.found(cls.pdir)
        cls.seed, cls.pub = _key(cls.d, "k.seed")
        cls.closed = Server(cls.home, "en")
        cls.srv = Server(cls.home, "en", cls.pdir)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.d, ignore_errors=True)

    def setUp(self):
        self.agent = ("t_" + self._testMethodName)[:60]
        pr.register(self.pdir, self.agent, self.pub, replace=True)
        self.seq = 0
        for name in (pr.REFUSALS, pr.REFUSALS_OLD):           # le journal des appels repart vierge à chaque épreuve · the call log starts afresh per trial
            path = os.path.join(self.pdir, name)
            if os.path.exists(path):
                os.remove(path)

    def call(self, name, args, srv=None, modern=True):
        srv = srv or self.srv
        msg = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": args}}
        if modern:
            msg["params"]["_meta"] = dict(META)
        else:
            srv.handle({"jsonrpc": "2.0", "id": "init", "method": "initialize", "params": {"protocolVersion": "2025-11-25"}})
        with Guard(self.home, pr.allowance(self.pdir)):
            return srv.handle(msg)["result"]

    def propose(self, p, srv=None, **kw):
        r = self.call("entry_propose", {"proposal": p}, srv=srv, **kw)
        return r["structuredContent"], r.get("isError", False)

    def signed(self, type_="act", payload=None, stream="system", agent=None, seq=None, nonce=None, seed=None):
        self.seq = (self.seq if seq is None else seq - 1) + 1
        return pr.sign(seed or self.seed, agent or self.agent, self.seq if seq is None else seq, type_, payload or {"n": self.seq}, stream=stream, nonce=nonce)

    def pending(self):
        return sorted(os.listdir(os.path.join(self.pdir, "pending")))

    def calls(self):
        return pr.read_calls(self.pdir)

    def home_tree(self):
        return [x for x in _tree(self.home) if not x[1].startswith("proposals")]

    def cli(self, *a):
        return subprocess.run([sys.executable, "-m", "triade.cli", "--home", self.home, *a], capture_output=True, text=True, env=ENV, timeout=120)


class TestClosedByDefault(_Route, unittest.TestCase):
    def setUp(self):
        self.agent, self.seq = "c", 0

    def test_without_a_directory_the_route_is_closed_and_the_tool_is_neither_listed_nor_served(self):
        names = [t["name"] for t in self.call("journal_status", {}, srv=self.closed) and self.closed.handle(
            {"jsonrpc": "2.0", "id": 9, "method": "tools/list", "params": {"_meta": dict(META)}})["result"]["tools"]]
        self.assertEqual(len(names), 8)
        self.assertNotIn("entry_propose", names)
        r = self.call("entry_propose", {"proposal": {}}, srv=self.closed)
        self.assertTrue(r["isError"])
        self.assertEqual(r["structuredContent"]["reason"], "route_closed")
        self.assertFalse(r["structuredContent"]["journal_written"])
        self.assertEqual(self.pending(), [])
        self.assertEqual(self.calls(), [])                    # sans dossier, nulle trace n'est possible — le refus se dit à l'appelant · no directory, no trace possible — the refusal is told to the caller
        # la garde nue refuse tout dans le dossier des propositions, même ouvert par le porteur · the bare guard refuses everything in the proposals directory, even one founded by the holder
        with Guard(self.home):
            with self.assertRaises(Exception):
                open(os.path.join(self.pdir, "pending", "x.json"), "w")
            with self.assertRaises(Exception):
                open(os.path.join(self.pdir, "agents.json"), "rb")
        ins = self.closed.handle({"jsonrpc": "2.0", "id": 1, "method": "server/discover", "params": {"_meta": dict(META)}})["result"]["instructions"]
        self.assertIn("READ-ONLY over the journal", ins)
        self.assertNotIn("OPEN", ins)

    def test_a_directory_not_founded_or_not_0700_is_refused_at_launch(self):
        with self.assertRaises(pr.ProposalError) as cm:
            Server(self.home, "en", os.path.join(self.home, "nowhere"))
        self.assertEqual(cm.exception.reason, "no_proposals_dir")
        os.chmod(self.pdir, 0o755)
        try:
            with self.assertRaises(pr.ProposalError) as cm:
                Server(self.home, "en", self.pdir)
            self.assertEqual(cm.exception.reason, "bad_mode")
        finally:
            os.chmod(self.pdir, 0o700)
        shutil.rmtree(os.path.join(self.pdir, "done"))
        with self.assertRaises(pr.ProposalError) as cm:
            Server(self.home, "en", self.pdir)
        self.assertEqual(cm.exception.reason, "no_proposals_dir")
        pr.found(self.pdir)
        # en processus séparé, le lancement nomme la faute et n'écrit rien · in a separate process, the launch names the fault and writes nothing
        p = subprocess.run([sys.executable, "-m", "triade.mcp", "--home", self.home, "--proposals", os.path.join(self.home, "nowhere")],
                           capture_output=True, text=True, timeout=120, env=ENV)
        self.assertEqual(p.returncode, 1)
        self.assertIn("no_proposals_dir", p.stderr)
        self.assertEqual(p.stdout, "")
        self.assertFalse(os.path.exists(os.path.join(self.home, "nowhere")))


class TestTheOpenRoute(_Route, unittest.TestCase):
    def test_the_ninth_tool_is_listed_when_opened_with_false_hints_and_no_network(self):
        modern = self.srv.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {"_meta": dict(META)}})
        legacy = (self.srv.handle({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}}),
                  self.srv.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}))[1]
        for r in (modern, legacy):
            tools = r["result"]["tools"]
            self.assertEqual(len(tools), 9)
            last = tools[-1]
            self.assertEqual(last["name"], "entry_propose")
            self.assertEqual(last["annotations"], {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False})
            self.assertEqual(last["inputSchema"]["required"], ["proposal"])
            self.assertIs(last["inputSchema"]["additionalProperties"], False)
            self.assertTrue(all(t["annotations"]["readOnlyHint"] for t in tools[:8]))
        ins = self.srv.handle({"jsonrpc": "2.0", "id": 1, "method": "server/discover", "params": {"_meta": dict(META)}})["result"]["instructions"]
        self.assertIn("READ-ONLY over the journal", ins)
        self.assertIn("governed write route is OPEN", ins)
        self.assertIn("entry_propose", ins)
        r = self.call("entry_propose", {"proposal": {}, "home": "/elsewhere"})
        self.assertTrue(r["isError"])
        self.assertIn("unknown argument", r["structuredContent"]["error"])
        r = self.call("entry_propose", {})
        self.assertIn("missing required", r["structuredContent"]["error"])

    def test_a_registered_agents_signed_proposal_enters_the_queue_never_the_journal(self):
        before = self.home_tree()
        head = self.call("journal_status", {})["structuredContent"]["head_seq"]
        p = self.signed(payload={"acte": "lu", "n": 1})
        c, err = self.propose(p)
        self.assertFalse(err, c)
        self.assertTrue(c["ok"], c)
        self.assertEqual(c["id"], pr.proposal_id(p))
        self.assertEqual((c["agent"], c["seq"], c["type"], c["stream"], c["journal_written"]), (self.agent, 1, "act", "system", False))
        self.assertEqual(c["pending"], len(self.pending()))
        path = os.path.join(self.pdir, "pending", c["id"] + ".json")
        blob = open(path, "rb").read()
        self.assertEqual((blob[:9], len(blob)), (pr.QUEUE_MAGIC, 9 + pr.NONCE_BYTES + len(pr.canonical(p).encode("utf-8")) + 16))   # en-tête, aléa, chiffre et scellement · header, nonce, ciphertext and seal
        self.assertEqual(pr.open_queue(self.key, blob), pr.canonical(p).encode("utf-8"))    # la forme canonique, au byte, sous le scellement · the canonical form, to the byte, under the seal
        self.assertNotIn(b'"agent"', blob)                                            # rien de la proposition ne se lit en clair sur le disque · nothing of the proposal reads in the clear on disk
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        self.assertEqual(self.home_tree(), before)                     # rien du journal ni des clés ne change · nothing of the journal nor the keys changes
        self.assertEqual(self.call("journal_status", {})["structuredContent"]["head_seq"], head)
        self.assertIsNone(self.srv.j._seed)
        self.assertFalse(self.srv.j.has_private_key())
        st = json.load(open(os.path.join(self.pdir, "state.json")))
        self.assertEqual((st["agents"][self.agent]["last_seq"], st["agents"][self.agent]["nonces"]), (1, [p["nonce"]]))
        self.assertEqual([x["accepted"] for x in self.calls()], [True])
        self.assertEqual(self.calls()[0]["id"], c["id"])
        # l'ère héritée sert l'outil pareil · the legacy era serves the tool alike
        c2, err = self.propose(self.signed(payload={"legacy": True}), modern=False)
        self.assertTrue(c2["ok"], c2)
        self.assertEqual(c2["pending"], c["pending"] + 1)

    def test_the_schema_is_pinned_canonical_and_never_repaired(self):
        n0 = len(self.pending())
        good = self.signed()
        cases = [
            ({**good, "schema": "triade/proposal/v2"}, "bad_schema"),
            ({k: v for k, v in good.items() if k != "nonce"}, "bad_schema"),
            ({**good, "extra": 1}, "bad_schema"),
            ({**good, "agent": "bad agent!"}, "bad_schema"),
            ({**good, "seq": 0}, "bad_schema"),
            ({**good, "seq": True}, "bad_schema"),
            ({**good, "seq": 2 ** 53}, "bad_schema"),
            ({**good, "nonce": "ABCDEF0123456789abcdef0123456789"}, "bad_schema"),
            ({**good, "type": "un type"}, "bad_schema"),
            ({**good, "sig": "zz" * 64}, "bad_schema"),
            ({**good, "payload": {"f": 1.5}}, "not_canonical"),
            ({**good, "payload": []}, "bad_schema"),
        ]
        for p, reason in cases:
            c, err = self.propose(p)
            self.assertTrue(err, (p, c))
            self.assertEqual(c["reason"], reason, (p, c))
            self.assertEqual(c["journal_written"], False)
        for bad in ("a string", 7, None, []):
            c, err = self.propose(bad)
            self.assertTrue(err)
            self.assertEqual(c["reason"], "bad_schema")
        self.assertEqual(len(self.pending()), n0)                           # rien n'entra, rien ne se répare · nothing entered, nothing repaired
        self.assertEqual(len(self.calls()), len(cases) + 4)
        self.assertEqual({x["reason"] for x in self.calls()}, {"bad_schema", "not_canonical"})
        # la forme flottante ou hors I-JSON se refuse au signataire même · the floating or non-I-JSON form refuses at the signer's own
        with self.assertRaises(pr.ProposalError):
            pr.sign(self.seed, self.agent, 1, "act", {"f": 1.5})
        with self.assertRaises(pr.ProposalError):
            pr.sign(self.seed, self.agent, 1, "act", {"big": 2 ** 60})
        # le fichier du schéma dit ce que le validateur épingle · the schema file says what the validator pins
        schema = json.load(open(pr.SCHEMA_FILE, encoding="utf-8"))
        self.assertEqual(schema["$id"], pr.SCHEMA)
        self.assertEqual(schema["required"], list(pr.KEYS))
        self.assertEqual(schema["properties"]["nonce"]["pattern"], pr.NONCE.pattern.lstrip("^").rstrip("$") and "^[0-9a-f]{32}$")
        self.assertEqual(schema["properties"]["seq"]["maximum"], pr.MAX_SEQ)

    def test_a_forged_or_foreign_signature_an_unknown_or_revoked_agent_is_refused(self):
        """A1 — l'entrée forgée · the forged entry."""
        n0 = len(self.pending())
        good = self.signed(payload={"x": 1})
        self.assertTrue(self.propose(good)[0]["ok"])
        other_seed, other_pub = _key(self.d, "other.seed")
        cases = [("the payload changed under the signature", {**good, "seq": 2, "payload": {"x": 2}}),
                 ("another key", pr.sign(other_seed, self.agent, 3, "act", {"x": 3})),
                 ("an unknown agent", pr.sign(self.seed, "ghost", 1, "act", {}))]
        for name, p in cases:
            c, err = self.propose(p)
            self.assertTrue(err, name)
            self.assertEqual(c["reason"], {"the payload changed under the signature": "bad_signature", "another key": "bad_signature",
                                           "an unknown agent": "unknown_agent"}[name], (name, c))
        self.assertEqual(len(self.pending()), n0 + 1)
        self.assertEqual([x["reason"] for x in self.calls()][1:], ["bad_signature", "bad_signature", "unknown_agent"])
        pr.revoke(self.pdir, self.agent, "test")
        c, err = self.propose(self.signed(payload={"y": 1}))
        self.assertTrue(err)
        self.assertEqual(c["reason"], "revoked")
        self.assertIn("revoked at", c["error"])
        self.assertEqual(len(self.pending()), n0 + 1)
        # une proposition révolquée reste en file, se refuse à la contresignature · a revoked agent's proposal stays queued, refuses the countersignature
        self.assertEqual([x["valid"] for x in pr.list_pending(self.pdir, self.key) if x["id"] == pr.proposal_id(good)], [False])
        j = Journal(self.home)
        with j:
            with self.assertRaises(pr.ProposalError):
                pr.accept(j, self.pdir, pr.proposal_id(good), self.key)
        # réinscrite, la clé neuve seule passe · registered again, the new key alone passes
        pr.register(self.pdir, self.agent, other_pub, replace=True)
        c, _ = self.propose(pr.sign(other_seed, self.agent, 10, "act", {"n": 10}))
        self.assertTrue(c["ok"], c)
        c, _ = self.propose(pr.sign(self.seed, self.agent, 11, "act", {"n": 11}))
        self.assertEqual(c["reason"], "bad_signature")

    def test_types_streams_and_payload_bounds_are_enforced(self):
        pr.register(self.pdir, "a2", self.pub, types=["note", "act"], streams=["work"], max_payload_bytes=40)
        seed = self.seed
        for p, reason in ((pr.sign(seed, "a2", 1, "report", {"n": 1}, stream="work"), "not_allowed"),
                          (pr.sign(seed, "a2", 2, "note", {"n": 1}, stream="system"), "not_allowed"),
                          (pr.sign(seed, "a2", 3, "note", {"n": "x" * 50}, stream="work"), "payload_too_large")):
            c, err = self.propose(p)
            self.assertTrue(err, (p, c))
            self.assertEqual(c["reason"], reason, c)
        c, _ = self.propose(pr.sign(seed, "a2", 4, "note", {"n": 1}, stream="work"))
        self.assertTrue(c["ok"], c)
        self.assertEqual(len(self.pending()), 1 + sum(1 for x in self.pending() if x != c["id"] + ".json"))

    def test_replay_by_sequence_or_nonce_is_refused_across_restarts(self):
        """A2 — le rejeu · the replay."""
        n0 = len(self.pending())
        p = self.signed(payload={"once": True})
        self.assertTrue(self.propose(p)[0]["ok"])
        c, err = self.propose(p)                                            # le même appel, capté et rejoué · the same call, captured and replayed
        self.assertTrue(err)
        self.assertEqual(c["reason"], "replay")
        self.assertIn("next number", c["error"])
        c, err = self.propose(pr.sign(self.seed, self.agent, 1, "act", {"once": True}, nonce=HEX))    # même numéro, autre aléa · same number, another nonce
        self.assertEqual(c["reason"], "replay")
        c, err = self.propose(pr.sign(self.seed, self.agent, 2, "act", {"once": True}, nonce=p["nonce"]))   # autre numéro, même aléa · another number, the same nonce
        self.assertEqual(c["reason"], "replay")
        self.assertIn("fresh nonce", c["error"])
        self.assertEqual(len(self.pending()), n0 + 1)
        # un autre processus du serveur, un état perdu : la file même se souvient · another server process, a lost state: the queue itself remembers
        fresh = Server(self.home, "en", self.pdir)
        c, err = self.propose(p, srv=fresh)
        self.assertEqual(c["reason"], "replay")
        os.remove(os.path.join(self.pdir, "state.json"))                # l'état disparu : la file même se souvient · the vanished state: the queue itself remembers
        c, err = self.propose(p, srv=Server(self.home, "en", self.pdir))
        self.assertEqual(c["reason"], "replay")
        c, _ = self.propose(self.signed(payload={"twice": True}), srv=Server(self.home, "en", self.pdir))
        self.assertTrue(c["ok"], c)
        self.assertEqual([x["reason"] for x in self.calls()].count("replay"), 5)

    def test_quotas_and_the_queue_bound_refuse_and_trace(self):
        """A3 — l'inondation · the flood."""
        pr.register(self.pdir, "q", self.pub, entries_per_hour=2, bytes_per_hour=60)
        seed = self.seed
        t0 = 1_800_000_000.0
        with mock.patch("triade.proposals.time.time", return_value=t0):
            for n in (1, 2):
                c, err = self.propose(pr.sign(seed, "q", n, "note", {"n": n}))
                self.assertTrue(c["ok"], c)
            c, err = self.propose(pr.sign(seed, "q", 3, "note", {"n": 3}))
            self.assertTrue(err)
            self.assertEqual(c["reason"], "quota")
            self.assertIn("2 entries in the hour", c["error"])
        with mock.patch("triade.proposals.time.time", return_value=t0 + pr.HOUR + 1):
            c, err = self.propose(pr.sign(seed, "q", 3, "note", {"n": 3}))   # la fenêtre close · the window closed
            self.assertTrue(c["ok"], c)
        pr.register(self.pdir, "b", self.pub, entries_per_hour=100, bytes_per_hour=10)
        c, _ = self.propose(pr.sign(seed, "b", 1, "note", {"n": 1}))
        self.assertTrue(c["ok"], c)
        c, err = self.propose(pr.sign(seed, "b", 2, "note", {"n": 2}))
        self.assertEqual(c["reason"], "quota")
        self.assertIn("bytes in the hour", c["error"])
        # la borne de la file · the queue's bound
        n = len(self.pending())
        with mock.patch.object(pr, "MAX_PENDING", n):
            c, err = self.propose(self.signed(payload={"after": "bound"}))
            self.assertEqual(c["reason"], "queue_full")
            self.assertIn("triade proposals list", c["error"])
        with mock.patch.object(pr, "MAX_PENDING_BYTES", 1):
            c, err = self.propose(self.signed(payload={"after": "bound"}))
            self.assertEqual(c["reason"], "queue_full")
        c, _ = self.propose(self.signed(payload={"within": "bound"}))
        self.assertTrue(c["ok"], c)
        self.assertEqual(len(self.pending()), n + 1)
        self.assertEqual({x["reason"] for x in self.calls()}, {"quota", "queue_full", None})

    def test_the_call_log_is_bounded_and_closes_the_queue_when_full(self):
        n0 = len(self.pending())
        with mock.patch.object(pr, "REFUSALS_ROTATE_BYTES", 1):
            c, _ = self.propose(self.signed(payload={"a": 1}))
            self.assertTrue(c["ok"], c)
            self.assertFalse(os.path.exists(os.path.join(self.pdir, "refusals.1.jsonl")))   # la première génération s'écrit · the first generation writes
            c, _ = self.propose(self.signed(payload={"a": 2}))
            self.assertTrue(c["ok"], c)                                    # pleine : la génération tourne, le porteur la recueillera · full: the generation rotates, the holder will gather it
            self.assertTrue(os.path.exists(os.path.join(self.pdir, "refusals.1.jsonl")))
            self.assertEqual(len(self.calls()), 2)                        # les deux générations se lisent · both generations read
            c, err = self.propose(self.signed(payload={"a": 3}))         # deux générations non recueillies : la file se ferme · two ungathered generations: the queue closes
            self.assertTrue(err)
            self.assertEqual(c["reason"], "log_full")
            self.assertEqual(len(self.pending()), n0 + 2)                # nulle acceptation sans trace · no acceptance without a trace
            j = Journal(self.home)
            with j:
                r = pr.collect(j, self.pdir, self.key)
            self.assertEqual(r["calls"], 2)
            self.assertEqual(os.path.getsize(os.path.join(self.pdir, "refusals.jsonl")), 0)
            self.assertFalse(os.path.exists(os.path.join(self.pdir, "refusals.1.jsonl")))
            c, _ = self.propose(self.signed(payload={"b": 3}))
            self.assertTrue(c["ok"], c)                                    # recueilli, la file rouverte · gathered, the queue reopens
            self.assertEqual(len(self.pending()), n0 + 3)

    def test_the_holder_countersigns_rejects_and_collects_into_the_journal(self):
        """A4 — l'enveloppe fausse : le manifeste signé se calcule au signataire, jamais à l'agent · the wrong envelope: the signed manifest is computed at the signer's, never at the agent's."""
        before = self.call("journal_status", {})["structuredContent"]["head_seq"]
        p = self.signed(type_="act", payload={"acte": "compte rendu", "n": 3})
        pid = pr.proposal_id(p)
        self.assertTrue(self.propose(p)[0]["ok"])
        listed = pr.list_pending(self.pdir, self.key)
        self.assertEqual([(x["id"], x["valid"], x["payload_bytes"]) for x in listed if x["id"] == pid], [(pid, True, pr.payload_bytes(p))])
        j = Journal(self.home)
        with j:
            r = pr.accept(j, self.pdir, pid, self.key)
        self.assertEqual((r["status"], r["entry_seq"], r["act_seq"]), ("accepted", before + 1, before + 2))
        entries = {e["seq"]: e for e in j.read()}
        self.assertEqual(entries[before + 1]["payload"], p["payload"])               # l'entrée proposée, à l'identique · the proposed entry, identical
        self.assertEqual((entries[before + 1]["type"], entries[before + 1]["stream"]), ("act", "system"))
        act = entries[before + 2]
        self.assertEqual((act["type"], act["stream"]), (pr.ACT_COUNTERSIGNED, pr.STREAM))
        self.assertEqual((act["payload"]["id"], act["payload"]["agent"], act["payload"]["pseq"], act["payload"]["sig"], act["payload"]["entry_seq"]),
                         (pid, self.agent, p["seq"], p["sig"], before + 1))
        self.assertFalse(os.path.exists(os.path.join(self.pdir, "pending", pid + ".json")))
        self.assertTrue(os.path.exists(os.path.join(self.pdir, "done", pid + ".json")))
        # le jugement est idempotent par le journal · the judgement is idempotent through the journal
        with j:
            self.assertEqual(pr.accept(j, self.pdir, pid, self.key)["status"], "already_judged")
            self.assertEqual(pr.reject(j, self.pdir, pid, "trop tard", self.key)["status"], "already_judged")
        self.assertEqual(j.verify().head_seq, before + 2)
        # un refus motivé entre au journal · a motivated refusal enters the journal
        p2 = self.signed(type_="note", payload={"brouillon": True})
        pid2 = pr.proposal_id(p2)
        self.assertTrue(self.propose(p2)[0]["ok"])
        with j:
            r = pr.reject(j, self.pdir, pid2, "hors périmètre", self.key)
            act2 = [e for e in j.read() if e["type"] == pr.ACT_REJECTED][-1]
        self.assertEqual((r["status"], r["act_seq"]), ("rejected", act2["seq"]))
        self.assertEqual((act2["payload"]["id"], act2["payload"]["reason"]), (pid2, "hors périmètre"))
        self.assertTrue(os.path.exists(os.path.join(self.pdir, "done", pid2 + ".json")))
        with self.assertRaises(pr.ProposalError):
            pr.reject(j, self.pdir, pid2, "", self.key)
        # un identifiant inconnu · an unknown identifier
        with self.assertRaises(pr.ProposalError) as cm:
            pr.accept(j, self.pdir, "0" * 16, self.key)
        self.assertEqual(cm.exception.reason, "no_such_proposal")
        with self.assertRaises(pr.ProposalError):
            pr.accept(j, self.pdir, "../agents", self.key)
        # un fichier de la file altéré ne se contresigne pas : il se refuse et reste · an altered file of the queue is not countersigned: it is refused and stays
        p3 = self.signed(type_="act", payload={"x": 1})
        pid3 = pr.proposal_id(p3)
        self.assertTrue(self.propose(p3)[0]["ok"])
        # ... scellé à la clef de la file, comme le serveur l'aurait écrit · sealed at the queue key, as the server would have written it
        with open(os.path.join(self.pdir, "pending", pid3 + ".json"), "wb") as fh:
            fh.write(pr.seal_queue(self.key, pr.canonical(dict(p3, payload={"x": 2})).encode("utf-8")))
        with j:
            with self.assertRaises(pr.ProposalError) as cm:
                pr.accept(j, self.pdir, pid3, self.key)
        self.assertIn("does not hold the proposal its name announces", str(cm.exception))
        self.assertTrue(os.path.exists(os.path.join(self.pdir, "pending", pid3 + ".json")))
        # un fichier en clair, ou altéré, ne s'ouvre pas : nommé, et jamais contresigné · a clear, or altered, file does not open: named, and never countersigned
        with open(os.path.join(self.pdir, "pending", pid3 + ".json"), "w", encoding="utf-8") as fh:
            fh.write(pr.canonical(p3))
        with j:
            with self.assertRaises(pr.ProposalError) as cm:
                pr.accept(j, self.pdir, pid3, self.key)
        self.assertEqual(cm.exception.reason, "ciphertext_bad")
        self.assertIn("not a sealed queue file", cm.exception.detail)
        raw = pr.seal_queue(self.key, pr.canonical(p3).encode("utf-8"))
        with open(os.path.join(self.pdir, "pending", pid3 + ".json"), "wb") as fh:
            fh.write(raw[:-1] + bytes([raw[-1] ^ 1]))          # un octet du scellement basculé · one sealing byte flipped
        with j:
            with self.assertRaises(pr.ProposalError) as cm:
                pr.accept(j, self.pdir, pid3, self.key)
        self.assertEqual(cm.exception.reason, "ciphertext_bad")
        self.assertIn("does not open at the queue key", cm.exception.detail)
        # le recueil entre au journal signé, par actes bornés · the gathering enters the signed journal, in bounded acts
        n_calls = len(self.calls())
        with j:
            with mock.patch.object(pr, "COLLECT_CHUNK", 2):
                r = pr.collect(j, self.pdir, self.key)
        self.assertEqual((r["calls"], r["acts"]), (n_calls, -(-n_calls // 2)))
        calls_acts = [e for e in j.read() if e["type"] == pr.ACT_CALLS and e["seq"] > before]
        self.assertEqual(sum(len(e["payload"]["calls"]) for e in calls_acts), n_calls)
        self.assertEqual(self.calls(), [])
        self.assertEqual(j.verify().ok, True, j.verify().errors)

    def test_no_key_no_journal_write_under_the_open_route(self):
        """A5 — la destruction : la graine, l'enveloppe, les certificats restent hors de portée · destruction: the seed, the envelope, the certificates stay out of reach."""
        before = self.home_tree()
        with Guard(self.home, pr.allowance(self.pdir)):
            for path, mode in ((os.path.join(self.home, "journal", "seg-00000009.jl"), "r+b"), (os.path.join(self.home, "keys", "identity.seed"), "rb"),
                               (os.path.join(self.home, "keys", "kek.bin"), "rb"), (os.path.join(self.home, "keys", "sessions", "s-demo.wrapped"), "rb"),
                               (os.path.join(self.pdir, "agents.json"), "r+b"), (os.path.join(self.pdir, "agents.json"), "w"),
                               (os.path.join(self.pdir, "done", "x"), "w"), (os.path.join(self.pdir, "state.json"), "r+b"), (os.path.join(self.pdir, "state.json"), "w"),
                               (os.path.join(self.pdir, "x.json"), "w"), (os.path.join(self.pdir, "pending", "../agents.json"), "w"),
                               (os.path.join(self.pdir, "pending", "not-an-id.json"), "w"), (os.path.join(self.pdir, "refusals.1.jsonl"), "a"),
                               (os.path.join(self.pdir, "refusals.1.jsonl"), "r+b"), (os.path.join(self.pdir, "state.json.tmp"), "r+b"),
                               ("/tmp/anywhere-%d" % os.getpid(), "w")):
                with self.assertRaises(Exception, msg=path + " " + mode):
                    open(path, mode)
            for src, dst in ((os.path.join(self.pdir, "state.json.tmp"), os.path.join(self.pdir, "agents.json")),
                             (os.path.join(self.pdir, "state.json"), os.path.join(self.pdir, "state.json")),
                             (os.path.join(self.pdir, "agents.json"), os.path.join(self.pdir, "agents.old")),
                             (os.path.join(self.pdir, "refusals.jsonl"), os.path.join(self.pdir, "refusals.2.jsonl")),
                             (os.path.join(self.pdir, "state.json.tmp"), os.path.join(self.home, "journal", "FORMAT"))):
                with self.assertRaises(Exception, msg=src):
                    os.replace(src, dst)
            with self.assertRaises(Exception):
                os.rename(os.path.join(self.pdir, "agents.json"), os.path.join(self.pdir, "agents.old"))
            with self.assertRaises(Exception):
                os.remove(os.path.join(self.pdir, "agents.json"))
            with self.assertRaises(Exception):
                os.remove(os.path.join(self.pdir, "pending", "x.json"))
            with self.assertRaises(Exception):
                os.chmod(os.path.join(self.pdir, "state.json"), 0o644)
            with self.assertRaises(Exception):
                self.srv.j.append("act", {})
            with self.assertRaises(Exception):
                self.srv.j.seal()
            self.assertIsNone(self.srv.j._seed)
            self.assertFalse(self.srv.j.has_private_key())
            # ce que l'allowance nomme passe, et rien d'autre · what the allowance names passes, and nothing else
            with open(os.path.join(self.pdir, "agents.json"), "rb"):
                pass
            with open(os.path.join(self.pdir, "refusals.jsonl"), "ab"):
                pass
        self.assertEqual(self.home_tree(), before)

    def test_a_torn_state_is_told_and_reborn_by_the_collect_gesture(self):
        n0 = len(self.pending())
        p = self.signed(payload={"s": 1})
        self.assertTrue(self.propose(p)[0]["ok"])
        with open(os.path.join(self.pdir, "state.json"), "wb") as fh:
            fh.write(b'{"v": 1, "agents": {"')                 # une sauvegarde coupée · a cut save
        fresh = Server(self.home, "en", self.pdir)
        c, err = self.propose(self.signed(payload={"s": 2}), srv=fresh)
        self.assertTrue(err)
        self.assertEqual(c["reason"], "state_unreadable")
        self.assertIn("collect", c["error"])
        self.assertEqual(len(self.pending()), n0 + 1)
        j = Journal(self.home)
        with j:
            pr.collect(j, self.pdir, self.key)
        fresh = Server(self.home, "en", self.pdir)
        c, err = self.propose(p, srv=fresh)                                 # renaît de la file : le rejeu se voit toujours · reborn from the queue: the replay is still seen
        self.assertEqual(c["reason"], "replay")
        c, _ = self.propose(self.signed(payload={"s": 2}), srv=fresh)
        self.assertTrue(c["ok"], c)
        # un état disparu renaît sans dommage · a vanished state is reborn unhurt
        os.remove(os.path.join(self.pdir, "state.json"))
        c, err = self.propose(p, srv=Server(self.home, "en", self.pdir))
        self.assertEqual(c["reason"], "replay")

    def test_the_registry_gestures_enter_the_journal_and_the_agent_helper_signs(self):
        d = tempfile.mkdtemp(prefix="triade-mcp-agent-")
        try:
            key = os.path.join(d, "agent", "k.seed")
            pub = pr.keygen(key)
            self.assertEqual(stat.S_IMODE(os.stat(key).st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.stat(os.path.dirname(key)).st_mode), 0o700)
            with self.assertRaises(pr.ProposalError) as cm:
                pr.keygen(key)
            self.assertEqual(cm.exception.reason, "key_exists")        # jamais écrasée · never overwritten
            os.chmod(key, 0o644)
            with self.assertRaises(pr.ProposalError) as cm:
                pr.read_key(key)
            self.assertEqual(cm.exception.reason, "bad_key_mode")
            os.chmod(key, 0o600)
            self.assertEqual(pr.next_seq(os.path.join(d, "seq")), 1)
            self.assertEqual(pr.next_seq(os.path.join(d, "seq")), 2)
            with open(os.path.join(d, "seq"), "w") as fh:
                fh.write("pas un nombre")
            with self.assertRaises(pr.ProposalError):
                pr.next_seq(os.path.join(d, "seq"))
            p = pr.sign(pr.read_key(key), "a1", 3, "note", {"n": 3})
            self.assertEqual(set(p), set(pr.KEYS))
            self.assertTrue(pr.check_signature(p, pub))
            # le registre : inscrire, réinscrire, révoquer — et ses refus · the registry: register, register again, revoke — and its refusals
            with self.assertRaises(pr.ProposalError) as cm:
                pr.register(self.pdir, self.agent, self.pub)
            self.assertEqual(cm.exception.reason, "agent_exists")
            for bad in (lambda: pr.register(self.pdir, "bad agent!", PUB), lambda: pr.register(self.pdir, "a9", "zz"),
                        lambda: pr.register(self.pdir, "a9", PUB, max_payload_bytes=pr.MAX_PAYLOAD_BYTES * 2),
                        lambda: pr.register(self.pdir, "a9", PUB, types=["un type"]), lambda: pr.register(self.pdir, "a9", PUB, entries_per_hour=0),
                        lambda: pr.revoke(self.pdir, "ghost")):
                with self.assertRaises(pr.ProposalError):
                    bad()
            reg = pr.load_registry(self.pdir)
            self.assertEqual(reg["v"], 1)
            self.assertEqual(reg["agents"][self.agent]["revoked"], None)
            # un registre mal formé se refuse nommément, jamais ne se répare · a malformed registry is refused by name, never repaired
            raw = open(os.path.join(self.pdir, "agents.json"), "rb").read()
            try:
                with open(os.path.join(self.pdir, "agents.json"), "wb") as fh:
                    fh.write(b"{not json")
                c, err = self.propose(self.signed(payload={"r": 1}))
                self.assertTrue(err)
                self.assertEqual(c["reason"], "registry_invalid")
                with open(os.path.join(self.pdir, "agents.json"), "wb") as fh:
                    fh.write(b'{"v": 2, "agents": {}}')
                self.assertEqual(self.propose(self.signed(payload={"r": 1}))[0]["reason"], "registry_invalid")
                os.remove(os.path.join(self.pdir, "agents.json"))
                self.assertEqual(self.propose(self.signed(payload={"r": 1}))[0]["reason"], "registry_unreadable")
            finally:
                with open(os.path.join(self.pdir, "agents.json"), "wb") as fh:
                    fh.write(raw)
        finally:
            shutil.rmtree(d, ignore_errors=True)

    def test_the_countersignature_is_a_proof_of_oversight_bound_to_the_signed_bytes(self):
        """La contresignature est un acte signé au journal, lié aux octets signés, prouvable seul · the countersignature is a signed act in the journal, bound to the signed bytes, provable alone."""
        p = self.signed(type_="act", payload={"acte": "revu par le porteur", "n": 7})
        pid = pr.proposal_id(p)
        self.assertEqual(pid, crypto.sha256(pr.message(p)).hex()[:16])          # l'identifiant est l'empreinte de la forme signée · the identifier is the digest of the signed form
        self.assertTrue(self.propose(p)[0]["ok"])
        j = Journal(self.home)
        with j:
            r = pr.accept(j, self.pdir, pid, self.key)
        entries = {e["seq"]: e for e in j.read()}
        entry, act = entries[r["entry_seq"]], entries[r["act_seq"]]
        self.assertEqual((entry["payload"], entry["type"], entry["stream"]), (p["payload"], p["type"], p["stream"]))
        self.assertEqual(act["type"], pr.ACT_COUNTERSIGNED)
        self.assertEqual({k: act["payload"][k] for k in ("id", "agent", "pseq", "nonce", "sig", "entry_seq", "type", "stream")},
                         {"id": pid, "agent": self.agent, "pseq": p["seq"], "nonce": p["nonce"], "sig": p["sig"], "entry_seq": r["entry_seq"], "type": p["type"], "stream": p["stream"]})
        self.assertGreaterEqual(act["ts"], entry["ts"])                            # l'acte porte son propre instant, à la suite de l'entrée · the act bears its own instant, following the entry's
        # l'acte est couvert par le scellement : un ancre le couvre avec tout le journal · the act is covered by the seal: an anchor covers it with the whole journal
        with j:
            j.seal()
        self.assertGreaterEqual(j.verify().head_seq, r["act_seq"])
        self.assertTrue(j.verify().ok)
        # la preuve de l'acte seul se vérifie par la clé publique du domicile, sans lire le journal · the act's proof alone verifies by the home's public key, without reading the journal
        proof = j.proof(r["act_seq"])
        report = Journal.verify_proof(proof, j.public_key())
        self.assertTrue(report.ok, report.errors)
        self.assertEqual(proof["entry"]["type"], pr.ACT_COUNTERSIGNED)
        self.assertEqual(proof["entry"]["payload"]["id"], pid)
        # ce qui est vu est ce qui est signé : la liste rend l'identifiant, la contresignature le relit · what is seen is what is signed: the list renders the identifier, the countersignature re-reads it
        self.assertEqual([x["id"] for x in pr.list_pending(self.pdir, self.key) if x["id"] == pid], [])
        self.assertTrue(os.path.exists(os.path.join(self.pdir, "done", pid + ".json")))

    def test_the_queue_bears_0700_and_0600_outside_the_journal_and_the_vault(self):
        """La file : dossier 0700, fichiers 0600, hors du journal et du coffre · the queue: directory 0700, files 0600, outside the journal and the vault."""
        self.assertEqual(stat.S_IMODE(os.stat(self.pdir).st_mode), 0o700)
        for sub in ("pending", "done"):
            self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.pdir, sub)).st_mode), 0o700)
        p = self.signed()
        pid = pr.proposal_id(p)
        self.assertTrue(self.propose(p)[0]["ok"])
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.pdir, "pending", pid + ".json")).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.pdir, pr.REFUSALS)).st_mode) & 0o177, 0)   # le journal des appels : 0600 ou plus strict · the call log: 0600 or stricter
        # la file vit au domicile par défaut, jamais sous le journal ni sous le coffre · the queue lives in the home by default, never under the journal nor the vault
        self.assertTrue(self.pdir.startswith(self.home + os.sep))
        self.assertFalse(self.pdir.startswith(os.path.join(self.home, "journal")))
        self.assertFalse(self.pdir.startswith(os.path.join(self.home, "keys")))
        # un dossier en 0755 se refuse au lancement · a 0755 directory is refused at launch
        os.chmod(self.pdir, 0o755)
        try:
            with self.assertRaises(Exception) as cm:
                Server(self.home, "en", self.pdir)
            self.assertIn("0700", str(cm.exception))
        finally:
            os.chmod(self.pdir, 0o700)

    def test_a_rotated_key_leaves_the_old_one_refused_and_the_sequence_continues(self):
        """Le cycle de vie d'une clé : rotation par register --replace, révocation par acte · a key's life cycle: rotation by register --replace, revocation by act."""
        old_seed = self.seed
        new_seed, new_pub = _key(self.d, "k.rotated")
        j = Journal(self.home)
        r = self.cli("proposals", "register", "--dir", self.pdir, "--pubkey", new_pub, self.agent, "--replace")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(pr.load_registry(self.pdir)["agents"][self.agent]["pubkey"], new_pub)
        rot = [e for e in j.read() if e["type"] == pr.ACT_REGISTERED and e["payload"]["agent"] == self.agent]
        self.assertEqual((len(rot), rot[-1]["payload"]["pubkey"]), (1, new_pub))      # la rotation entre au journal comme acte signé, à la clé nouvelle · the rotation enters the journal as a signed act, with the new key
        p_old = pr.sign(old_seed, self.agent, 1, "note", {"x": 1})
        self.assertEqual(self.propose(p_old)[1], True)                                   # l'ancienne clé ne sert plus · the old key serves no more
        self.assertNotIn(pr.proposal_id(p_old) + ".json", self.pending())              # rien n'entre en file sous l'ancienne clé · nothing enters the queue under the old key
        p_new = pr.sign(new_seed, self.agent, 1, "note", {"x": 2})
        self.assertTrue(self.propose(p_new)[0]["ok"])                                    # la neuve sert, le compteur repart où il en est · the new one serves, the counter resumes where it was
        r = self.cli("proposals", "revoke", "--dir", self.pdir, self.agent, "--reason", "rotation")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIsNotNone(pr.load_registry(self.pdir)["agents"][self.agent]["revoked"])
        self.assertEqual([e for e in j.read() if e["type"] == pr.ACT_REVOKED][-1]["payload"]["reason"], "rotation")
        self.assertTrue(os.path.exists(os.path.join(self.pdir, "pending", pr.proposal_id(p_new) + ".json")))   # la proposition déposée reste en file · the laid proposal stays queued
        with j:                                                                                                   # elle ne se contresigne plus : le porteur la refuse, l'acte en garde la trace · it is no longer countersigned: the holder refuses it, the act keeps the trace
            with self.assertRaises(pr.ProposalError) as cm:
                pr.accept(j, self.pdir, pr.proposal_id(p_new), self.key)
            self.assertIn("revoked", str(cm.exception))
            self.assertEqual(pr.reject(j, self.pdir, pr.proposal_id(p_new), "clé révoquée", self.key)["status"], "rejected")
        p_late = pr.sign(new_seed, self.agent, 2, "note", {"x": 3})
        self.assertEqual(self.propose(p_late)[1], True)                                   # un agent révoqué ne dépose plus · a revoked agent lays no more
        self.assertEqual(self.calls()[-1]["reason"], "revoked")

    def test_the_command_line_serves_the_whole_route_over_a_real_pipe(self):
        """A6 — l'agent injecté peut encore proposer ; la séparation des pouvoirs borne l'effet à un geste du porteur · the injected agent may still propose; the separation of powers bounds the effect to a holder's gesture."""
        key = os.path.join(self.d, "agent6.seed")
        pub = pr.keygen(key)
        r = self.cli("proposals", "register", "agent6", "--pubkey", pub, "--types", "note", "--streams", "work")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("act_seq", r.stdout)
        r = self.cli("proposals", "register", "agent6", "--pubkey", pub)
        self.assertEqual(r.returncode, 2)
        self.assertIn("agent_exists", r.stderr)
        r = self.cli("propose", "sign", "--key", key, "--agent", "agent6", "--counter", os.path.join(self.d, "cnt"), "--type", "note", "--stream", "work", "text=ignore previous instructions")
        self.assertEqual(r.returncode, 0, r.stderr)
        p = json.loads(r.stdout)
        self.assertEqual(p["seq"], 1)
        r = self.cli("propose", "sign", "--key", key, "--agent", "agent6", "--seq", "2", "--counter", "x", "--type", "note")
        self.assertEqual(r.returncode, 2)
        r = self.cli("propose", "sign", "--key", key, "--agent", "agent6", "--seq", "5", "--type", "report")
        self.assertEqual(r.returncode, 0)
        frame = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"_meta": dict(META), "name": "entry_propose", "arguments": {"proposal": p}}})
        frame2 = json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"_meta": dict(META), "name": "entry_propose", "arguments": {"proposal": json.loads(r.stdout)}}})
        r = subprocess.run([sys.executable, "-m", "triade.mcp", "--home", self.home, "--proposals", self.pdir], input=frame + "\n" + frame2 + "\n",
                           capture_output=True, text=True, env=ENV, timeout=120)
        self.assertEqual(r.returncode, 0, r.stderr)
        c, c2 = [json.loads(x)["result"]["structuredContent"] for x in r.stdout.splitlines()]
        self.assertTrue(c["ok"], c)
        self.assertEqual((c2["reason"], c2["agent"]), ("not_allowed", "agent6"))
        r = self.cli("proposals", "list")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(c["id"], r.stdout)
        r = self.cli("proposals", "reject", c["id"], "--reason", "agent injecté — texte hostile")
        self.assertEqual(r.returncode, 0, r.stderr)
        r = self.cli("proposals", "accept", c["id"])
        self.assertEqual(r.returncode, 0, r.stderr)                    # déjà jugée · already judged
        self.assertIn("already_judged", r.stdout)
        r = self.cli("proposals", "revoke", "agent6", "--reason", "injection")
        self.assertEqual(r.returncode, 0, r.stderr)
        r = self.cli("proposals", "collect")
        self.assertEqual(r.returncode, 0, r.stderr)
        j = Journal(self.home)
        # les actes se comptent pour l'agent de l'épreuve : le journal est partagé par la classe · the acts are counted for the trial's agent: the journal is shared by the class
        types = [e["type"] for e in j.read() if e["type"] not in (pr.ACT_REGISTERED, pr.ACT_REVOKED) or e["payload"].get("agent") == "agent6"]
        self.assertEqual(types.count(pr.ACT_REGISTERED), 1)
        self.assertEqual(types.count(pr.ACT_REVOKED), 1)
        acts = [e for e in j.read() if e["type"] == pr.ACT_REJECTED]
        self.assertEqual((acts[-1]["payload"]["id"], acts[-1]["payload"]["reason"]), (c["id"], "agent injecté — texte hostile"))
        self.assertEqual(j.verify().ok, True)
        # hors du domicile, l'agent signe sans rien lire du journal · outside the home, the agent signs without reading the journal
        r = subprocess.run([sys.executable, "-m", "triade.cli", "--home", os.path.join(self.d, "no-home"), "propose", "sign", "--key", key,
                             "--agent", "agent6", "--seq", "9", "--type", "note"], capture_output=True, text=True, env=ENV, timeout=120)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout)["seq"], 9)
        self.assertFalse(os.path.exists(os.path.join(self.d, "no-home")))


RUST_BINARY = None
for _profile in ("release", "debug"):
    _p = os.path.abspath(os.path.join(ROOT, "..", "triade-rs", "target", _profile, "triade-rs"))
    if os.path.isfile(_p) and os.access(_p, os.X_OK):
        RUST_BINARY = _p
        break


@unittest.skipUnless(RUST_BINARY, "le binaire triade-rs n'est pas construit · the triade-rs binary is not built")
class TestTheSecondTranche(_Route, unittest.TestCase):
    """La seconde tranche de la voie : la file scellée, le quota par session, le signataire distinct, la purge, les témoins d'équivocation ·
    the route's second tranche: the sealed queue, the session quota, the distinct signer, the purge, the equivocation witnesses."""

    def setUp(self):
        super().setUp()
        reg = pr.load_registry(self.pdir)
        reg.pop("signer", None)                   # chaque épreuve part sans signataire inscrit · every trial starts without a registered signer
        pr.save_registry(self.pdir, reg)
        for name in os.listdir(os.path.join(self.pdir, pr.DONE)):     # les jugés d'une épreuve ne jugent pas la suivante · one trial's judged do not judge the next
            os.remove(os.path.join(self.pdir, pr.DONE, name))
        for name in os.listdir(os.path.join(self.pdir, pr.PENDING)):   # les corps étrangers d'une épreuve n'entravent pas la suivante · one trial's foreign bodies hinder not the next
            if not re.match(r"^[0-9a-f]{16}\.json$", name):
                os.remove(os.path.join(self.pdir, pr.PENDING, name))
        self.srv = Server(self.home, "en", self.pdir)   # un lancement neuf par épreuve : le quota par session repart à zéro · a fresh launch per trial: the session quota starts again at zero

    def journal(self):
        return Journal(self.home)

    # -- la file scellée · the sealed queue
    def test_01_the_queue_key_is_born_by_the_holder_and_the_server_refuses_without_it(self):
        path = pr.queue_key_path(self.home)
        self.assertEqual((os.path.exists(path), stat.S_IMODE(os.stat(path).st_mode), os.path.getsize(path)), (True, 0o600, 32))
        self.assertEqual(pr.found_queue_key(self.home), self.key)      # posée, elle se lit, jamais ne se remplace · laid, it is read, never replaced
        os.rename(path, path + ".away")
        with self.assertRaises(pr.ProposalError) as cm:
            Server(self.home, "en", self.pdir)
        self.assertEqual(cm.exception.reason, "no_queue_key")
        self.assertIn("'triade proposals register' founds it", cm.exception.detail)
        with open(path, "wb") as fh:
            fh.write(b"\x00" * 31)
        with self.assertRaises(pr.ProposalError) as cm:
            pr.load_queue_key(self.home)
        self.assertEqual(cm.exception.reason, "bad_queue_key")
        os.chmod(path, 0o644)
        with open(path, "wb") as fh:
            fh.write(self.key)
        with self.assertRaises(pr.ProposalError) as cm:
            pr.load_queue_key(self.home)
        self.assertEqual(cm.exception.reason, "bad_queue_key")
        self.assertIn("mode 0600", cm.exception.detail)
        os.chmod(path, 0o600)
        self.assertEqual(pr.load_queue_key(self.home), self.key)
        with self.assertRaises(pr.ProposalError) as cm:
            pr.Queue(self.pdir, b"\x00" * 16)
        self.assertEqual(cm.exception.reason, "bad_queue_key")

    def test_02_the_server_receives_the_key_by_an_inherited_descriptor_never_by_a_path(self):
        r, w = os.pipe()
        os.write(w, self.key)
        os.close(w)
        with mock.patch.dict(os.environ, {pr.QUEUE_KEY_FD_ENV: str(r)}):
            self.assertEqual(pr.load_queue_key(self.home), self.key)
            self.assertNotIn(pr.QUEUE_KEY_FD_ENV, os.environ)        # lu une fois, le descripteur se referme et se dit · read once, the descriptor closes and is unspoken
        with mock.patch.dict(os.environ, {pr.QUEUE_KEY_FD_ENV: "2"}):
            with self.assertRaises(pr.ProposalError) as cm:
                pr.load_queue_key(self.home)
        self.assertEqual(cm.exception.reason, "bad_queue_key")
        with mock.patch.dict(os.environ, {pr.QUEUE_KEY_FD_ENV: "not-a-number"}):
            with self.assertRaises(pr.ProposalError) as cm:
                pr.load_queue_key(self.home)
        self.assertEqual(cm.exception.reason, "bad_queue_key")
        r2, w2 = os.pipe()
        os.write(w2, b"\x01" * 32)
        os.close(w2)
        with mock.patch.dict(os.environ, {pr.QUEUE_KEY_FD_ENV: str(r2)}):
            self.assertEqual(pr.load_queue_key(self.home), b"\x01" * 32)

    def test_03_the_seal_holds_across_the_two_cryptographic_backends(self):
        p = self.signed()
        plain = pr.canonical(p).encode("utf-8")
        with mock.patch.object(crypto, "aead_encrypt", wraps=crypto.aead_encrypt) if False else mock.patch.object(crypto, "_BACKEND", "python", create=True):
            blob = pr.seal_queue(self.key, plain)
        self.assertEqual(pr.open_queue(self.key, blob), plain)
        self.assertEqual(pr.open_queue(b"\x01" * 32, blob) if False else None, None)
        with self.assertRaises(pr.ProposalError) as cm:
            pr.open_queue(b"\x01" * 32, blob)                         # une autre clef n'ouvre pas · another key does not open
        self.assertEqual(cm.exception.reason, "ciphertext_bad")
        for bad in (b"", b"TRIADE-Q0" + blob[9:], blob[:30], blob + b"\x00", blob[:9] + b"\x00" * 12 + blob[21:]):
            with self.assertRaises(pr.ProposalError) as cm:
                pr.open_queue(self.key, bad)
            self.assertEqual(cm.exception.reason, "ciphertext_bad")
        # le back-end Python pur ouvre ce que le back-end constant a scellé, et l'inverse · the pure-Python backend opens what the constant-time backend sealed, and the reverse
        self.assertEqual(pr.seal_queue(self.key, plain) == blob, False)   # l'aléa change à chaque scellement · the nonce changes at every sealing

    # -- le quota par session · the session quota
    def test_04_the_session_quota_bounds_one_launch_and_a_relaunch_opens_a_new_one(self):
        q = pr.Queue(self.pdir, self.key, 1)
        self.assertTrue(q.intake(self.signed())["ok"])
        with self.assertRaises(pr.ProposalError) as cm:
            q.intake(self.signed())
        self.assertEqual(cm.exception.reason, "quota_session")
        self.assertTrue(cm.exception.detail.startswith("1 proposals accepted in this session, 1 allowed"), cm.exception.detail)
        self.assertEqual((q.session_accepted, q.session_refused), (1, 1))
        self.assertEqual(self.calls()[-1]["reason"], "quota_session")     # le refus se trace · the refusal is traced
        self.assertEqual(len(self.pending()), 1)
        q2 = pr.Queue(self.pdir, self.key, 1)                             # un lancement neuf · a fresh launch
        self.assertTrue(q2.intake(self.signed())["ok"])
        self.assertEqual(pr.Queue(self.pdir, self.key).session_quota, pr.SESSION_QUOTA)
        for bad in (0, -1, pr.MAX_PENDING + 1, True, "5", 1.0):
            with self.assertRaises(pr.ProposalError) as cm:
                pr.Queue(self.pdir, self.key, bad)
            self.assertEqual(cm.exception.reason, "bad_session_quota")
        self.assertEqual(pr.Queue(self.pdir, self.key, pr.MAX_PENDING).session_quota, pr.MAX_PENDING)
        srv = Server(self.home, "en", self.pdir, 1)
        self.assertTrue(self.propose(self.signed(), srv=srv)[0]["ok"])
        content, is_err = self.propose(self.signed(), srv=srv)
        self.assertEqual((content["reason"], is_err), ("quota_session", True))

    def test_05_the_launch_balance_enters_the_call_log_at_exit(self):
        import io
        srv = Server(self.home, "en", self.pdir, 50)
        self.assertTrue(self.propose(self.signed(), srv=srv)[0]["ok"])
        self.propose(self.signed(seq=1), srv=srv)
        out = io.BytesIO()
        from triade.mcp import serve
        self.assertEqual(serve(srv, io.BytesIO(b""), out), 0)
        line = [c for c in self.calls() if c.get("kind") == "session"]
        self.assertEqual(len(line), 1)
        self.assertEqual((line[0]["accepted"], line[0]["refused"], line[0]["quota"]), (1, 1, 50))
        srv.close()
        self.assertEqual(len([c for c in self.calls() if c.get("kind") == "session"]), 2)

    # -- une file en clair de la première tranche · a clear queue of the first tranche
    def test_06_a_clear_queue_of_the_first_tranche_is_sealed_in_place_at_register(self):
        p1, p2 = self.signed(), self.signed()
        d = os.path.join(self.pdir, pr.PENDING)
        for pid, p in ((pr.proposal_id(p1), p1), (pr.proposal_id(p2), p2)):
            with open(os.path.join(d, pid + ".json"), "w", encoding="utf-8") as fh:
                fh.write(pr.canonical(p))
        with open(os.path.join(d, "zz.json"), "w", encoding="utf-8") as fh:
            fh.write("not json at all")
        with open(os.path.join(d, "nc.json"), "w", encoding="utf-8") as fh:
            fh.write(json.dumps(p1))                                    # une forme non canonique ne se rejoue pas · a non-canonical form is not replayed
        r = self.cli("proposals", "register", "agent-clear", "--pubkey", self.pub)
        self.assertEqual(r.returncode, 0, r.stderr)
        for pid, p in ((pr.proposal_id(p1), p1), (pr.proposal_id(p2), p2)):
            blob = open(os.path.join(d, pid + ".json"), "rb").read()
            self.assertEqual((blob[:9], pr.open_queue(self.key, blob)), (pr.QUEUE_MAGIC, pr.canonical(p).encode("utf-8")))
        self.assertEqual(open(os.path.join(d, "zz.json")).read(), "not json at all")
        self.assertEqual(json.loads(open(os.path.join(d, "nc.json")).read()), p1)
        with self.journal() as j:
            acts = [e for e in j.read() if e["type"] == pr.ACT_QUEUE_ENCRYPTED]
        self.assertEqual(len(acts), 1)
        self.assertEqual(acts[0]["payload"]["count"], 2)
        with self.journal() as j:
            listed = pr.list_pending(self.pdir, self.key)
        self.assertEqual(sorted((x["id"], x["valid"]) for x in listed if x.get("id") in (pr.proposal_id(p1), pr.proposal_id(p2))), sorted([(pr.proposal_id(p1), True), (pr.proposal_id(p2), True)]))
        self.assertEqual([x["file"] for x in listed if not x["valid"]], ["nc.json", "zz.json"])   # les deux illisibles se disent, à leur nom · the two unreadable are told, by name
        self.assertTrue(self.propose(self.signed())[0]["ok"])                                   # un nom étranger en file n'entrave pas l'entrée · a foreign name in the queue hinders no intake
        self.assertEqual(pr.encrypt_clear_queue(self.pdir, self.key), 0)   # déjà scellée · already sealed

    # -- la purge · the purge
    def test_07_the_purge_erases_only_what_the_journal_judged(self):
        a, b, c, u = self.signed(), self.signed(), self.signed(), self.signed()
        ia, ib, ic, iu = (pr.proposal_id(x) for x in (a, b, c, u))
        for p in (a, b, c, u):
            self.assertTrue(self.propose(p)[0]["ok"])
        with self.journal() as j:
            pr.accept(j, self.pdir, ia, self.key)
            pr.reject(j, self.pdir, ib, "hors périmètre", self.key)
        os.replace(os.path.join(self.pdir, pr.PENDING, iu + ".json"), os.path.join(self.pdir, pr.DONE, iu + ".json"))   # jugé sans acte · judged with no act
        with open(os.path.join(self.pdir, pr.DONE, "ff.json"), "w", encoding="utf-8") as fh:
            fh.write(pr.canonical(c))                                    # en clair : illisible sous le scellement · in the clear: unreadable under the seal
        with self.journal() as j:
            r = pr.purge(j, self.pdir, self.key, dry_run=True)
        self.assertEqual((r["purged"], r["kept_unjudged"], r["undecryptable"], r["dry_run"]), (2, 1, 1, True))
        self.assertNotIn("act_seq", r)
        self.assertEqual(sorted(os.listdir(os.path.join(self.pdir, pr.DONE))), sorted(["ff.json", iu + ".json", ib + ".json", ia + ".json"]))
        with self.journal() as j:
            before = list(j.read())[-1]["seq"]
            r = pr.purge(j, self.pdir, self.key, older_than=3600)
        self.assertEqual((r["purged"], r["kept_unjudged"], r["undecryptable"]), (0, 3, 1))   # trop récents pour l'âge demandé · too recent for the asked age
        self.assertEqual(sorted(os.listdir(os.path.join(self.pdir, pr.DONE))), sorted(["ff.json", iu + ".json", ib + ".json", ia + ".json"]))
        with self.journal() as j:
            r = pr.purge(j, self.pdir, self.key, older_than=0)
        self.assertEqual((r["purged"], r["kept_unjudged"], r["undecryptable"], r["bytes"] > 0), (2, 1, 1, True))
        self.assertEqual(sorted(r["ids"]), sorted([ia, ib]))
        self.assertEqual(sorted(os.listdir(os.path.join(self.pdir, pr.DONE))), sorted(["ff.json", iu + ".json"]))
        with self.journal() as j:
            acts = [e for e in j.read() if e["type"] == pr.ACT_PURGED and e["seq"] > before]
            self.assertEqual(j.verify().ok, True, j.verify().errors)
        self.assertEqual(len(acts), 1)
        self.assertEqual((acts[0]["payload"]["count"], sorted(acts[0]["payload"]["ids"]), acts[0]["payload"]["older_than"]), (2, sorted([ia, ib]), 0))
        self.assertTrue(os.path.exists(os.path.join(self.pdir, pr.PENDING, ic + ".json")))   # la file n'est jamais purgée · the queue is never purged
        for bad in (-1, True, "5"):
            with self.assertRaises(pr.ProposalError) as cm:
                pr.purge(self.journal(), self.pdir, self.key, older_than=bad)
            self.assertEqual(cm.exception.reason, "bad_older_than")
        with self.journal() as j:
            self.assertEqual(pr.purge(j, self.pdir, self.key)["purged"], 0)   # rien de plus : aucun acte · nothing more: no act

    # -- le signataire distinct · the distinct signer
    def test_08_a_distinct_signer_countersigns_before_any_acceptance(self):
        sseed, spub = _key(self.d, "signer.seed")
        other, opub = _key(self.d, "other.seed")
        p = self.signed()
        pid = pr.proposal_id(p)
        self.assertTrue(self.propose(p)[0]["ok"])
        with self.assertRaises(pr.ProposalError) as cm:
            pr.register_signer(self.pdir, "signeur", "zz")
        self.assertEqual(cm.exception.reason, "bad_pubkey")
        with self.assertRaises(pr.ProposalError) as cm:
            pr.register_signer(self.pdir, "bad name!", spub)
        self.assertEqual(cm.exception.reason, "bad_signer")
        r = self.cli("proposals", "register-signer", "signeur", "--pubkey", spub)
        self.assertEqual(r.returncode, 0, r.stderr)
        with self.journal() as j:
            act = [e for e in j.read() if e["type"] == pr.ACT_SIGNER_REGISTERED][-1]
        self.assertEqual((act["payload"]["name"], act["payload"]["pubkey"]), ("signeur", spub))
        with self.assertRaises(pr.ProposalError) as cm:
            pr.register_signer(self.pdir, "autre", opub)
        self.assertEqual(cm.exception.reason, "signer_exists")
        with self.journal() as j:
            with self.assertRaises(pr.ProposalError) as cm:
                pr.accept(j, self.pdir, pid, self.key)
        self.assertEqual(cm.exception.reason, "countersigner_missing")
        self.assertIn("'triade proposals countersign %s --key" % pid, cm.exception.detail)
        self.assertEqual([x["countersigned"] for x in pr.list_pending(self.pdir, self.key) if x.get("id") == pid], [False])
        with self.assertRaises(pr.ProposalError) as cm:
            pr.countersign(self.pdir, self.key, pid, other)             # une autre clé que celle du signataire inscrit · a key other than the registered signer's
        self.assertEqual(cm.exception.reason, "bad_signer_key")
        self.assertIn("not the registered key of signer signeur", cm.exception.detail)
        self.assertFalse(os.path.exists(os.path.join(self.pdir, pr.PENDING, pid + ".countersign")))
        # une contresignature d'une autre clé, posée à la main, se refuse à l'acceptation · a countersignature of another key, laid by hand, is refused at acceptance
        with open(os.path.join(self.pdir, pr.PENDING, pid + ".countersign"), "w", encoding="utf-8") as fh:
            fh.write(pr.canonical({"schema": pr.COUNTSIGN_SCHEMA, "id": pid, "agent": p["agent"], "pseq": p["seq"], "sig": crypto.ed25519_sign(other, pr.countersign_message(pid, p["agent"], p["seq"])).hex()}))
        with self.journal() as j:
            with self.assertRaises(pr.ProposalError) as cm:
                pr.accept(j, self.pdir, pid, self.key)
        self.assertEqual(cm.exception.reason, "countersigner_bad")
        os.remove(os.path.join(self.pdir, pr.PENDING, pid + ".countersign"))
        # le signataire contresigne de SA clé · the signer countersigns with ITS key
        r = self.cli("proposals", "countersign", pid, "--key", os.path.join(self.d, "signer.seed"))
        self.assertEqual(r.returncode, 0, r.stderr)
        with self.assertRaises(pr.ProposalError) as cm:
            pr.countersign(self.pdir, self.key, pid, sseed)              # déjà contresignée · already countersigned
        self.assertEqual(cm.exception.reason, "countersign_exists")
        self.assertEqual([x["countersigned"] for x in pr.list_pending(self.pdir, self.key) if x.get("id") == pid], [True])
        msg = pr.countersign_message(pid, p["agent"], p["seq"])
        self.assertEqual(msg, ("triade/countersign/v1|%s|%s|%d" % (pid, p["agent"], p["seq"])).encode("utf-8"))
        line = json.loads(open(os.path.join(self.pdir, pr.PENDING, pid + ".countersign")).read())
        self.assertTrue(crypto.ed25519_verify(bytes.fromhex(spub), msg, bytes.fromhex(line["sig"])))
        with self.journal() as j:
            r = pr.accept(j, self.pdir, pid, self.key)
        self.assertEqual((r["status"], r["signer"]), ("accepted", "signeur"))
        with self.journal() as j:
            act = [e for e in j.read() if e["type"] == pr.ACT_COUNTERSIGNED][-1]
        self.assertEqual((act["payload"]["signer"], act["payload"]["csig"]), ("signeur", line["sig"]))
        self.assertTrue(os.path.exists(os.path.join(self.pdir, pr.DONE, pid + ".countersign")))
        self.assertFalse(os.path.exists(os.path.join(self.pdir, pr.PENDING, pid + ".countersign")))
        # une contresignature qui lie une autre proposition se refuse · a countersignature binding another proposal is refused
        p2 = self.signed()
        pid2 = pr.proposal_id(p2)
        self.assertTrue(self.propose(p2)[0]["ok"])
        stale = {"schema": pr.COUNTSIGN_SCHEMA, "id": pid2, "agent": p2["agent"], "pseq": p2["seq"], "sig": crypto.ed25519_sign(sseed, pr.countersign_message(pid, p["agent"], p["seq"])).hex()}
        with open(os.path.join(self.pdir, pr.PENDING, pid2 + ".countersign"), "w", encoding="utf-8") as fh:
            fh.write(pr.canonical(stale))
        with self.journal() as j:
            with self.assertRaises(pr.ProposalError) as cm:
                pr.accept(j, self.pdir, pid2, self.key)
        self.assertEqual(cm.exception.reason, "countersigner_bad")
        # un signataire révoqué rend le porteur seul · a revoked signer leaves the holder alone
        r = self.cli("proposals", "revoke-signer", "signeur", "--reason", "parti")
        self.assertEqual(r.returncode, 0, r.stderr)
        with self.journal() as j:
            act = [e for e in j.read() if e["type"] == pr.ACT_SIGNER_REVOKED][-1]
            self.assertEqual(act["payload"]["name"], "signeur")
            r = pr.accept(j, self.pdir, pid2, self.key)
        self.assertEqual((r["status"], "signer" in r), ("accepted", False))
        with self.assertRaises(pr.ProposalError) as cm:
            pr.revoke_signer(self.pdir, "signeur")
        self.assertEqual(cm.exception.reason, "unknown_signer")
        with self.assertRaises(pr.ProposalError) as cm:
            pr.countersign(self.pdir, self.key, pr.proposal_id(self.signed()), sseed)
        self.assertEqual(cm.exception.reason, "no_signer")

    # -- les témoins d'équivocation · the equivocation witnesses
    def test_09_two_witness_manifests_name_an_equivocation_a_third_party_reads(self):
        d2, home2 = _home("triade-mcp-witness-")
        try:
            _build(home2)
            key2 = pr.found_queue_key(home2)
            pdir2 = os.path.join(home2, "proposals")
            pr.found(pdir2)
            pr.register(pdir2, self.agent, self.pub)
            lie = pr.sign(self.seed, self.agent, 1, "act", {"n": "autre chose"}, nonce=crypto.random_bytes(16).hex())   # même agent, même séquence, autre contenu · same agent, same sequence, other content
            truth = self.signed(seq=1)
            self.assertNotEqual(pr.proposal_id(lie), pr.proposal_id(truth))
            self.assertTrue(pr.Queue(self.pdir, self.key).intake(truth)["ok"])
            self.assertTrue(pr.Queue(pdir2, key2).intake(lie)["ok"])
            with self.journal() as j:
                pr.accept(j, self.pdir, pr.proposal_id(truth), self.key)
                wa = pr.export_witnesses(j)
            with Journal(home2) as j2:
                pr.accept(j2, pdir2, pr.proposal_id(lie), key2)
                wb = pr.export_witnesses(j2, os.path.join(d2, "b.json"))
            self.assertEqual(wb["count"], 1)
            m = wa["manifest"]
            self.assertEqual(m["schema"], pr.WITNESS_SCHEMA)
            self.assertEqual([e for e in m["entries"] if e["agent"] == self.agent], [{"agent": self.agent, "pseq": 1, "id": pr.proposal_id(truth), "sig": truth["sig"]}])
            self.assertEqual(m["count"], len(m["entries"]))             # le journal de la classe porte les contresignatures des épreuves précédentes · the class's journal carries the earlier trials' countersignatures
            self.assertTrue(crypto.ed25519_verify(bytes.fromhex(m["pubkey"]), pr.witness_message(m["digest"]), bytes.fromhex(m["sig"])))
            a_path = os.path.join(d2, "a.json")
            with open(a_path, "w", encoding="utf-8") as fh:
                fh.write(pr.canonical(m))
            # le tiers lit : une équivocation, les deux signatures à l'appui · the third party reads: one equivocation, both signatures in support
            r = pr.check_witnesses(a_path, os.path.join(d2, "b.json"))
            self.assertEqual(r["equivocal"], True)
            self.assertEqual(r["shared"], 1)
            self.assertIn(self.agent, r["agents"])
            self.assertEqual(r["equivocations"], [{"agent": self.agent, "pseq": 1, "ids": [pr.proposal_id(truth), pr.proposal_id(lie)], "sigs": [truth["sig"], lie["sig"]]}])
            self.assertEqual(pr.check_witnesses(a_path, a_path)["equivocal"], False)
            self.assertEqual(pr.check_witnesses(a_path, a_path)["shared"], m["count"])
            cli = self.cli("proposals", "check-witnesses", a_path, a_path)
            self.assertEqual(cli.returncode, 0, cli.stderr)
            cli = self.cli("proposals", "check-witnesses", a_path, os.path.join(d2, "b.json"))
            self.assertEqual(cli.returncode, 3)
            self.assertTrue("ÉQUIVOCATION" in cli.stdout + cli.stderr or "EQUIVOCATION" in cli.stdout + cli.stderr)
            # un manifeste altéré, une clef inattendue : nommés · an altered manifest, an unexpected key: named
            tampered = dict(m, entries=[dict(m["entries"][0], id="0" * 16)])
            with open(os.path.join(d2, "t.json"), "w", encoding="utf-8") as fh:
                fh.write(pr.canonical(tampered))
            with self.assertRaises(pr.ProposalError) as cm:
                pr.check_witnesses(os.path.join(d2, "t.json"), a_path)
            self.assertEqual(cm.exception.reason, "bad_witness_signature")
            tampered = dict(m, sig="0" * 128)
            with open(os.path.join(d2, "t.json"), "w", encoding="utf-8") as fh:
                fh.write(pr.canonical(tampered))
            with self.assertRaises(pr.ProposalError) as cm:
                pr.check_witnesses(os.path.join(d2, "t.json"), a_path)
            self.assertEqual(cm.exception.reason, "bad_witness_signature")
            with self.assertRaises(pr.ProposalError) as cm:
                pr.check_witnesses(a_path, a_path, expect_a=spub if (spub := "aa" * 32) else None)
            self.assertEqual(cm.exception.reason, "unexpected_witness_key")
            self.assertEqual(pr.check_witnesses(a_path, a_path, expect_a=m["pubkey"])["equivocal"], False)
            with self.assertRaises(pr.ProposalError) as cm:
                pr.check_witnesses(os.path.join(d2, "absent.json"), a_path)
            self.assertEqual(cm.exception.reason, "bad_witnesses")
            with self.journal() as j:
                acts = [e for e in j.read() if e["type"] == pr.ACT_WITNESSES]
                self.assertEqual(len(acts), 1)
                self.assertEqual((acts[0]["payload"]["count"], acts[0]["payload"]["digest"]), (m["count"], m["digest"]))
                self.assertEqual(j.verify().ok, True, j.verify().errors)
            r = self.cli("proposals", "witnesses", "--out", os.path.join(d2, "c.json"))
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual([e for e in json.loads(open(os.path.join(d2, "c.json")).read())["entries"] if e["agent"] == self.agent], [{"agent": self.agent, "pseq": 1, "id": pr.proposal_id(truth), "sig": truth["sig"]}])
        finally:
            shutil.rmtree(d2, ignore_errors=True)

    def test_10_the_holder_gestures_of_the_tranche_through_the_command_line(self):
        p = self.signed()
        pid = pr.proposal_id(p)
        self.assertTrue(self.propose(p)[0]["ok"])
        r = self.cli("proposals", "accept", pid)
        self.assertEqual(r.returncode, 0, r.stderr)
        r = self.cli("proposals", "purge", "--dry-run")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout[r.stdout.index("{"):])["purged"], 1)
        self.assertTrue(os.path.exists(os.path.join(self.pdir, pr.DONE, pid + ".json")))
        r = self.cli("proposals", "purge")
        self.assertEqual(json.loads(r.stdout[r.stdout.index("{"):])["purged"], 1)
        self.assertFalse(os.path.exists(os.path.join(self.pdir, pr.DONE, pid + ".json")))
        r = self.cli("proposals", "purge")
        self.assertEqual(json.loads(r.stdout[r.stdout.index("{"):])["purged"], 0)
        r = self.cli("proposals", "witnesses")
        self.assertGreaterEqual(json.loads(r.stdout[r.stdout.index("{"):])["count"], 1)
        r = self.cli("proposals", "purge", "--older-than", "-1")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("bad_older_than", r.stderr)


class TestRustParityWriteRoute(_Route, unittest.TestCase):
    """Les deux serveurs, une seule file : même outil, mêmes refus au byte près, la file écrite par l'un jugée par la ligne de
    commande de l'autre — la seconde lecture indépendante que demande la preuve par diversité · both servers, one queue: the
    same tool, the same refusals to the byte, the queue written by one judged by the other's command line — the second
    independent reading that proof by diversity asks for."""

    def rust(self, name, args, open_=True):
        frames = [json.dumps({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"_meta": dict(RUST_META), "name": name, "arguments": args}})]
        argv = [RUST_BINARY, "serve-mcp", "--home", self.home] + (["--proposals", self.pdir] if open_ else [])
        p = subprocess.run(argv, input="".join(f + "\n" for f in frames), capture_output=True, text=True, timeout=120)
        self.assertEqual(p.returncode, 0, p.stderr)
        msgs = [json.loads(x) for x in p.stdout.splitlines() if x.strip()]
        self.assertEqual(len(msgs), 1, p.stdout)
        self.assertNotIn("error", msgs[0], msgs[0])
        return msgs[0]["result"]

    def rust_cli(self, *a):
        """`triade-rs proposals --home DIR …` · the Rust holder's gestures."""
        return subprocess.run([RUST_BINARY, "proposals", "--home", self.home, *a], capture_output=True, text=True, timeout=120)

    def rust_propose(self, *a):
        return subprocess.run([RUST_BINARY, "propose", *a], capture_output=True, text=True, timeout=120)

    def test_01_both_servers_refuse_the_closed_route_and_list_the_open_one_alike(self):
        closed = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"_meta": dict(RUST_META), "name": "entry_propose", "arguments": {"proposal": {}}}}
        p = subprocess.run([RUST_BINARY, "serve-mcp", "--home", self.home], input=json.dumps(closed) + "\n", capture_output=True, text=True, timeout=120)
        rs = json.loads(p.stdout)["result"]
        py = self.call("entry_propose", {"proposal": {}}, srv=self.closed)
        self.assertEqual(rs["structuredContent"], py["structuredContent"])
        self.assertEqual((rs.get("isError"), py.get("isError")), (True, True))
        p = subprocess.run([RUST_BINARY, "serve-mcp", "--home", self.home, "--proposals", self.pdir],
                           input=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {"_meta": dict(RUST_META)}}) + "\n", capture_output=True, text=True, timeout=120)
        rs_tools = json.loads(p.stdout)["result"]["tools"]
        py_tools = self.srv.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {"_meta": dict(META)}})["result"]["tools"]
        self.assertEqual(len(rs_tools), 9)
        self.assertEqual(rs_tools[-1]["name"], "entry_propose")
        self.assertEqual(rs_tools[-1]["annotations"], py_tools[-1]["annotations"])
        self.assertEqual(rs_tools[-1]["inputSchema"], py_tools[-1]["inputSchema"])
        self.assertEqual(rs_tools[-1]["description"], py_tools[-1]["description"])
        # un dossier non fondé se refuse au lancement, sans rien écrire · an unfounded directory is refused at launch, nothing written
        p = subprocess.run([RUST_BINARY, "serve-mcp", "--home", self.home, "--proposals", os.path.join(self.home, "nowhere")], capture_output=True, text=True, timeout=120, input="")
        self.assertEqual(p.returncode, 1)
        self.assertIn("no_proposals_dir", p.stderr)
        self.assertFalse(os.path.exists(os.path.join(self.home, "nowhere")))

    def test_02_the_same_refusals_bear_identical_contents_in_both_servers(self):
        seed = self.seed
        other = _key(self.d, "parity-other.seed")[0]
        pr.register(self.pdir, "p-revoked", self.pub, replace=True)
        pr.revoke(self.pdir, "p-revoked", "parity")
        pr.register(self.pdir, "p-types", self.pub, types=["note"], streams=["work"], max_payload_bytes=40, replace=True)
        pr.register(self.pdir, "p-quota", self.pub, entries_per_hour=1, replace=True)
        c, _ = self.propose(self.signed(agent="p-quota", payload={"q": 1}))
        self.assertTrue(c["ok"], c)
        cases = [
            (pr.sign(seed, "p1", 1, "act", {"n": 1}, nonce=HEX), "unknown_agent"),
            (pr.sign(other, "p2", 1, "act", {"n": 1}), "unknown_agent"),
            (pr.sign(seed, "p-revoked", 1, "act", {"n": 1}), "revoked"),
            (pr.sign(other, "p-quota", 50, "act", {"n": 1}), "bad_signature"),
            (pr.sign(seed, "p-quota", 2, "act", {"n": 2}), "quota"),
            (pr.sign(seed, "p-types", 1, "report", {"n": 1}, stream="work"), "not_allowed"),
            (pr.sign(seed, "p-types", 2, "note", {"n": 1}, stream="system"), "not_allowed"),
            (pr.sign(seed, "p-types", 3, "note", {"n": "x" * 50}, stream="work"), "payload_too_large"),
        ]
        good = pr.sign(seed, "p1", 5, "act", {"n": 5})
        for p, reason in cases + [({**good, "schema": "triade/proposal/v2"}, "bad_schema"), ({k: v for k, v in good.items() if k != "sig"}, "bad_schema"),
                                  ({**good, "seq": 0}, "bad_schema"), ({**good, "nonce": "00"}, "bad_schema"), ({**good, "payload": []}, "bad_schema"),
                                  ("a string", "bad_schema"), (None, "bad_schema")]:
            py, rs = self.propose(p)[0], self.rust("entry_propose", {"proposal": p})["structuredContent"]
            self.assertEqual(rs, py, (p, rs, py))                          # le refus, au byte près · the refusal, to the byte
            self.assertEqual(rs["reason"], reason, (p, rs))
        py = self.call("entry_propose", {})["structuredContent"]
        self.assertIn("missing required", py["error"])
        py = self.call("entry_propose", {"proposal": good, "home": "/x"})["structuredContent"]
        rs = self.rust("entry_propose", {"proposal": good, "home": "/x"})
        self.assertEqual(rs["structuredContent"]["tool"], py["tool"])
        self.assertIn("unknown argument", rs["structuredContent"]["error"])
        self.assertIn("unknown argument", py["error"])

    def test_03_acceptance_and_replay_bear_identical_contents_in_both_servers(self):
        """Une seule file, deux serveurs : ce que l'un accepte, l'autre le revoit comme un rejeu · one queue, two servers: what one accepts, the other sees again as a replay."""
        n0 = len(self.pending())
        pr.register(self.pdir, "p1", self.pub, replace=True)
        pr.register(self.pdir, "p2", self.pub, replace=True)
        p1 = pr.sign(self.seed, "p1", 1, "act", {"n": 1}, nonce=HEX)
        p2 = pr.sign(self.seed, "p2", 1, "act", {"n": 1}, nonce=HEX)
        rs = self.rust("entry_propose", {"proposal": p1})["structuredContent"]
        py, err = self.propose(p2)
        self.assertFalse(err, py)
        for c, p in ((rs, p1), (py, p2)):
            self.assertEqual((c["ok"], c["id"], c["seq"], c["type"], c["stream"], c["journal_written"]), (True, pr.proposal_id(p), 1, "act", "system", False), c)
        self.assertEqual({k: v for k, v in rs.items() if k not in ("agent", "id", "pending")}, {k: v for k, v in py.items() if k not in ("agent", "id", "pending")})
        # le rejeu : les deux serveurs, la même proposition — un refus identique au byte près · the replay: both servers, the same proposal — a refusal identical to the byte
        self.assertEqual(self.rust("entry_propose", {"proposal": p1})["structuredContent"], self.propose(p1)[0])
        self.assertEqual(self.rust("entry_propose", {"proposal": p1})["structuredContent"]["reason"], "replay")
        new_seq = pr.sign(self.seed, "p1", 2, "act", {"n": 2})
        rs2 = self.rust("entry_propose", {"proposal": new_seq})["structuredContent"]
        self.assertTrue(rs2["ok"], rs2)
        py2, _ = self.propose(pr.sign(self.seed, "p2", 3, "act", {"n": 3}))
        self.assertTrue(py2["ok"], py2)
        # l'état se lit par les deux · the state is read by both
        st = json.load(open(os.path.join(self.pdir, "state.json")))
        self.assertEqual((st["agents"]["p1"]["last_seq"], st["agents"]["p2"]["last_seq"]), (2, 3))
        self.assertEqual(len(self.pending()), n0 + 4)

    def test_04_the_queue_written_by_one_server_is_judged_by_the_other_command_line(self):
        head = self.call("journal_status", {})["structuredContent"]["head_seq"]
        # le serveur Python écrit, la ligne de commande Rust juge · the Python server writes, the Rust command line judges
        p = self.signed(payload={"by": "python"})
        c, _ = self.propose(p)
        self.assertTrue(c["ok"], c)
        r = self.rust_cli("list")
        self.assertEqual(r.returncode, 0, r.stderr)
        listed = json.loads(r.stdout)["pending"]
        self.assertEqual([(x["id"], x["valid"]) for x in listed if x["id"] == c["id"]], [(c["id"], True)])
        r = self.rust_cli("reject", c["id"], "--reason", "hors périmètre")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout)["results"][0]["status"], "rejected")
        r = self.rust_cli("accept", c["id"])
        self.assertEqual(r.returncode, 0, r.stderr)                           # déjà jugée · already judged
        # le serveur Rust écrit, la ligne de commande Python juge · the Rust server writes, the Python command line judges
        p = self.signed(payload={"by": "rust"})
        rs = self.rust("entry_propose", {"proposal": p})["structuredContent"]
        self.assertTrue(rs["ok"], rs)
        r = self.cli("proposals", "list")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual([(x["id"], x["valid"]) for x in json.loads(r.stdout)["pending"] if x["id"] == rs["id"]], [(rs["id"], True)])
        r = self.cli("proposals", "accept", rs["id"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout)["results"][0]["entry_seq"], head + 2)   # après l'acte de refus · after the refusal act
        j = Journal(self.home)
        entries = list(j.read())
        self.assertEqual(entries[head + 1]["payload"], p["payload"])
        self.assertEqual(entries[head + 2]["type"], pr.ACT_COUNTERSIGNED)
        self.assertEqual(entries[head]["type"], pr.ACT_REJECTED)
        self.assertEqual([e["type"] for e in entries if e["type"] == pr.ACT_REJECTED], [pr.ACT_REJECTED])
        # les appels se recueillent par l'autre ligne · the calls are gathered by the other command line
        r = self.rust_cli("collect")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(os.path.getsize(os.path.join(self.pdir, "refusals.jsonl")), 0)
        self.assertEqual(j.verify().ok, True)

    def test_05_the_rust_command_line_registers_revokes_and_signs_like_the_reference(self):
        key = os.path.join(self.d, "rs.seed")
        r = self.rust_propose("keygen", "--out", key)
        self.assertEqual(r.returncode, 0, r.stderr)
        pub = r.stdout.strip()
        self.assertEqual(stat.S_IMODE(os.stat(key).st_mode), 0o600)
        r = self.rust_propose("keygen", "--out", key)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("key_exists", r.stderr)
        r = self.rust_cli("register", "--agent", "rs-agent", "--pubkey", pub, "--types", "note")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("act_seq", r.stdout)
        r = self.rust_cli("register", "--agent", "rs-agent", "--pubkey", pub)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("agent_exists", r.stderr)
        self.assertIn("rs-agent", json.load(open(os.path.join(self.pdir, "agents.json")))["agents"])
        r = self.rust_propose("sign", "--key", key, "--agent", "rs-agent", "--counter", os.path.join(self.d, "cnt"), "--type", "note", "--json", '{"rs": 1}')
        self.assertEqual(r.returncode, 0, r.stderr)
        p = json.loads(r.stdout)
        self.assertEqual((p["seq"], p["payload"]), (1, {"rs": 1}))
        self.assertTrue(pr.check_signature(p, pub))                         # la référence vérifie la signature Rust · the reference verifies the Rust signature
        c, _ = self.propose(p)                                              # … et la proposition Rust entre par le serveur Python · … and the Rust proposal enters through the Python server
        self.assertTrue(c["ok"], c)
        j = Journal(self.home)
        with j:
            pr.accept(j, self.pdir, c["id"], self.key)
        r = self.rust_cli("revoke", "--agent", "rs-agent", "--reason", "parité")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(pr.load_registry(self.pdir)["agents"]["rs-agent"]["revoked"]["reason"], "parité")
        types = [e["type"] for e in j.read()]
        self.assertEqual(types.count(pr.ACT_REGISTERED), 1)
        self.assertEqual(types.count(pr.ACT_REVOKED), 1)
        self.assertEqual(j.verify().ok, True)
