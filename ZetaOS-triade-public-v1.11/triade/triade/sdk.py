"""TRIADE v2 — le SDK Python : une porte d'entrée minimale pour l'intégrateur · the Python SDK: a minimal gateway for the integrator.

FR — Ce module n'ajoute aucune garantie : il tient le cœur par ses fonctions publiques (journal, identité, sessions) et rend
les gestes d'une première preuve lisibles en quelques lignes — initialiser un domicile, écrire, sceller, vérifier, prouver une
entrée seule, la faire vérifier par un tiers contre la clé publique. Les refus du cœur se lèvent tels quels (`JournalError`,
`PayloadError`, `SessionError`, `KeyDestroyed`) : le SDK ne les avale jamais. Hors de ce module, tout ce que la spécification
dit des garanties et des résidus s'applique.
EN — This module adds no guarantee: it holds the core through its public functions (journal, identity, sessions) and makes the
gestes of a first proof readable in a few lines — initialise a home, write, seal, verify, prove one entry alone, have a third
party verify it against the public key. The core's refusals raise as they are (`JournalError`, `PayloadError`, `SessionError`,
`KeyDestroyed`): the SDK never swallows them. Outside this module, everything the specification says of guarantees and
residues applies.

    from triade.sdk import Triade
    with Triade.init("~/.local/share/triade-demo") as t:      # ou · or Triade(path) pour rouvrir · to reopen
        e = t.append("agent.act", {"tool": "search", "ok": True})
        t.seal()
        assert t.verify()
        assert Triade.verify_proof(t.proof(e["seq"]), t.public_key())
"""
from __future__ import annotations

import os
from typing import Any

from . import identity
from .journal import Journal, JournalError, PayloadError
from .sessions import KeyDestroyed, SessionError, SessionStore

__all__ = ["Triade", "JournalError", "PayloadError", "SessionError", "KeyDestroyed"]


class Triade:
    """Un domicile TRIADE tenu par ses objets publics · a TRIADE home held through its public objects."""

    def __init__(self, home: str, *, fsync: str = "always", max_entries: int = 10_000, max_bytes: int = 64 * 1024 * 1024):
        self.journal = Journal(os.path.expanduser(home), fsync=fsync, max_entries=max_entries, max_bytes=max_bytes)
        self.sessions = SessionStore(self.journal)

    @classmethod
    def init(cls, home: str, *, fsync: str = "always", max_entries: int = 10_000, max_bytes: int = 64 * 1024 * 1024) -> "Triade":
        """Fonde un domicile neuf : identité de signature, liaison identité/scellement au journal, enveloppe de session en fichier (0600).
        Un domicile déjà fondé se rouvre par `Triade(home)`. · Founds a fresh home: signing identity, identity/sealing binding in the
        journal, a file-based session envelope (0600). An already founded home reopens with `Triade(home)`."""
        t = cls(home, fsync=fsync, max_entries=max_entries, max_bytes=max_bytes)
        with t.journal:
            t.journal.ensure_identity()
            identity.append_genesis(t.journal)
            if not os.path.exists(os.path.join(t.journal.kdir, "kek.bin")):
                t.sessions.setup_file()
        return t

    def __enter__(self) -> "Triade":
        self.journal.__enter__()
        return self

    def __exit__(self, *exc: Any) -> None:
        self.journal.__exit__(*exc)

    # ---- le journal · the journal ----------------------------------------------------------------
    def append(self, type: str, payload: dict | None = None, *, stream: str = "system") -> dict:
        """Une entrée au journal ; rendue en dictionnaire (numéro, hachage) · an entry to the journal; returned as a dict (number, hash)."""
        return self.journal.append(type, payload, stream=stream).to_dict()

    def seal(self, reason: str = "sdk") -> dict | None:
        """Scelle le segment actif ; rend le manifeste signé ou None si rien à sceller · seals the active segment; returns the signed manifest or None."""
        return self.journal.seal(reason)

    def verify(self) -> bool:
        """Revérifie tout (chaîne, scellement, signatures) ; vrai ou faux, le détail à `report()` · re-verifies everything; true or false, the detail in `report()`."""
        return self.journal.verify().ok

    def report(self) -> dict:
        """Le verdict complet de vérification · the full verification verdict."""
        return self.journal.verify().as_dict()

    def head(self) -> dict:
        """La tête du journal : numéro et hachage de la dernière entrée · the journal's head: number and hash of the last entry."""
        seq, h = self.journal.head()
        return {"seq": seq, "hash": h}

    def public_key(self) -> str | None:
        """La clé publique de signature, en hexadécimal — celle qu'un tiers épingle · the signing public key, hexadecimal — the one a third party pins."""
        pk = self.journal.public_key()
        return pk.hex() if pk else None

    def proof(self, seq: int) -> dict:
        """La preuve d'inclusion d'une entrée seule · the inclusion proof of one entry alone."""
        return self.journal.proof(seq)

    @staticmethod
    def verify_proof(proof: dict, public_key_hex: str) -> bool:
        """Vérifie une preuve contre une clé publique donnée — le geste du tiers · verifies a proof against a given public key — the third party's move."""
        return Journal.verify_proof(proof, bytes.fromhex(public_key_hex)).ok

    # ---- les sessions IA · the AI sessions ---------------------------------------------------------
    def session_create(self, title: str | None = None, sid: str | None = None) -> str:
        return self.sessions.create(sid=sid, title=title)

    def session_turn(self, sid: str, role: str, text: str, meta: dict | None = None) -> int:
        return self.sessions.append_turn(sid, role, text, meta)

    def session_checkpoint(self, sid: str, state: dict) -> int:
        return self.sessions.checkpoint(sid, state)

    def session_resume(self, sid: str) -> dict:
        return self.sessions.resume(sid)

    def session_destroy(self, sid: str) -> int:
        """Efface par destruction de clé ; la lecture suivante lève `KeyDestroyed`, le journal se vérifie encore · erases by key
        destruction; the next read raises `KeyDestroyed`, the journal still verifies."""
        return self.sessions.destroy(sid)

    def session_list(self) -> list[dict]:
        return self.sessions.list()

    # ---- l'état · the state ------------------------------------------------------------------------
    def status(self) -> dict:
        """Un seul coup d'œil : tête, vérification, clé publique, format, sessions · one glance: head, verification, public key, format, sessions."""
        return {"head": self.head(), "verified": self.verify(), "public_key": self.public_key(),
                "format": self.journal.format_version(), "sessions": len(self.session_list())}
