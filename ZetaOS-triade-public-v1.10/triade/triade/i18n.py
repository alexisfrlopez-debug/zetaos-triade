"""TRIADE v2 — catalogues de messages (français, anglais) et chaîne de repli.

Aucune clé ne s'affiche jamais : une clé absente d'une langue retombe sur
l'autre langue livrée. Les épreuves vérifient que chaque clé existe dans les
deux langues.

Message catalogues (French, English) and the fallback chain: a key missing in
one language falls back on the other delivered language; a raw key is never
shown. The trials check every key exists in both languages.
"""
from __future__ import annotations

import os

CATALOG: dict[str, tuple[str, str]] = {
    # (français, english)
    "init.created": ("Journal TRIADE initialisé : %s", "TRIADE journal initialised: %s"),
    "init.exists": ("Le journal existe déjà : %s", "The journal already exists: %s"),
    "init.signed": ("Signature Ed25519 active ; clé publique : %s", "Ed25519 signing active; public key: %s"),
    "init.unsigned": ("Journal non signé (aucune clé) : la chaîne détecte la corruption, pas la réécriture intégrale", "Unsigned journal (no key): the chain detects corruption, not a full rewrite"),
    "init.kek.file": ("Enveloppe des clés de session : fichier %s (0600)", "Session key envelope: file %s (0600)"),
    "init.kek.pass": ("Enveloppe des clés de session : phrase secrète (%s)", "Session key envelope: passphrase (%s)"),
    "append.ok": ("Entrée %s consignée (%s)", "Entry %s recorded (%s)"),
    "verify.ok": ("Journal intègre : %s entrées, %s segments scellés, tête %s", "Journal intact: %s entries, %s sealed segments, head %s"),
    "verify.ko": ("Journal ALTÉRÉ : %s", "Journal TAMPERED: %s"),
    "verify.anchor.ok": ("Ancrage externe vérifié jusqu'à l'entrée %s", "External anchor verified up to entry %s"),
    "seal.ok": ("Segment %s scellé (%s entrées, signature %s)", "Segment %s sealed (%s entries, signature %s)"),
    "seal.nothing": ("Rien à sceller", "Nothing to seal"),
    "proposals.registered": ("Agent %s inscrit au registre des propositions (clé %s…), acte %s", "Agent %s registered at the proposals registry (key %s…), act %s"),
    "proposals.revoked": ("Agent %s révoqué, acte %s", "Agent %s revoked, act %s"),
    "proposals.accepted": ("Proposition %s contresignée : entrée %s, acte %s", "Proposal %s countersigned: entry %s, act %s"),
    "proposals.rejected": ("Proposition %s refusée : acte %s", "Proposal %s rejected: act %s"),
    "proposals.already": ("Proposition %s déjà jugée (%s, acte %s)", "Proposal %s already judged (%s, act %s)"),
    "proposals.collected": ("%s appels recueillis au journal en %s actes", "%s calls gathered into the journal in %s acts"),
    "proposals.nothing": ("Rien à recueillir", "Nothing to gather"),
    "proposals.list": ("La file tient %s proposition(s), dont %s valide(s)", "The queue holds %s proposal(s), %s of them valid"),
    "proposals.queue_key": ("Clef de la file posée au coffre (%s), 0600 — les fichiers de la file sont scellés à cette clef", "Queue key laid at the vault (%s), 0600 — the queue's files are sealed at this key"),
    "proposals.encrypted": ("%s fichier(s) en clair de la première tranche scellé(s) sur place, acte %s", "%s clear file(s) of the first tranche sealed in place, act %s"),
    "proposals.signer": ("Signataire %s inscrit (clé %s…), acte %s — toute acceptation exige sa contresignature", "Signer %s registered (key %s…), act %s — every acceptance requires its countersignature"),
    "proposals.signer_revoked": ("Signataire %s révoqué, acte %s", "Signer %s revoked, act %s"),
    "proposals.countersigned": ("Proposition %s contresignée par le signataire (fichier pending/%s.countersign)", "Proposal %s countersigned by the signer (file pending/%s.countersign)"),
    "proposals.purged": ("%s proposition(s) jugée(s) purgée(s) (%s octets), %s gardée(s) non jugée(s), %s illisible(s), acte %s", "%s judged proposal(s) purged (%s bytes), %s kept unjudged, %s unreadable, act %s"),
    "proposals.purge_nothing": ("Rien à purger : %s gardée(s) non jugée(s), %s illisible(s)", "Nothing to purge: %s kept unjudged, %s unreadable"),
    "proposals.witnesses": ("Manifeste des témoins exporté : %s contresignature(s), condensat %s…, acte %s", "Witnesses' manifest exported: %s countersignature(s), digest %s…, act %s"),
    "proposals.check.clean": ("Deux manifestes, %s (agent, séquence) partagés, aucune équivocation", "Two manifests, %s shared (agent, sequence), no equivocation"),
    "proposals.check.equivocal": ("ÉQUIVOCATION : %s (agent, séquence) disent deux identifiants différents", "EQUIVOCATION: %s (agent, sequence) tell two different identifiers"),
    "propose.keygen": ("Clé de proposition posée en %s — clé publique : %s", "Proposal key laid at %s — public key: %s"),
    "anchor.hint": ("Publiez cette ancre hors de la machine (dépôt distant, sauvegarde, service d'horodatage)", "Publish this anchor outside the machine (remote repository, backup, timestamping service)"),
    "anchor.check.ok": ("L'ancre externe est toujours vérifiable", "The external anchor still verifies"),
    "anchor.check.ko": ("L'ancre externe ne se vérifie plus : %s", "The external anchor no longer verifies: %s"),
    "key.none": ("Aucune clé de signature", "No signing key"),
    "session.created": ("Session %s créée", "Session %s created"),
    "session.turn": ("Tour %s consigné (chiffré)", "Turn %s recorded (encrypted)"),
    "session.checkpoint": ("Bloc de reprise %s posé (chiffré)", "Resume block %s laid (encrypted)"),
    "session.destroyed": ("Session %s effacée : clé détruite, %s entrées illisibles à jamais", "Session %s erased: key destroyed, %s entries unreadable forever"),
    "session.locked": ("Le magasin de clés est fermé : déverrouillez-le (phrase secrète ou fichier)", "The key store is locked: unlock it (passphrase or file)"),
    "session.wrongpass": ("La phrase secrète n'ouvre pas le magasin de clés", "The passphrase does not open the key store"),
    "session.keydestroyed": ("La clé de cette session fut détruite : son contenu est illisible", "This session's key was destroyed: its content is unreadable"),
    "export.ok": ("Export écrit : %s (%s entrées%s)", "Export written: %s (%s entries%s)"),
    "export.encrypted": (", chiffré côté client", ", client-side encrypted"),
    "doctor.ok": ("Posture saine", "Sound posture"),
    "doctor.ko": ("Posture : des défauts sont nommés ci-dessus", "Posture: defects are named above"),
    "doctor.pure": ("Voie Python pur active : ni Ed25519 ni Poly1305 n'y sont à temps constant — posez la bibliothèque 'cryptography' en production", "Pure-Python route active: neither Ed25519 nor Poly1305 is constant-time there — lay the 'cryptography' library in production"),
    "doctor.residue": ("Clés sur %s (%s) : l'écrasement d'une clé détruite peut laisser des octets sur le support — tmpfs ou effacement matériel pour une garantie physique", "Keys on %s (%s): overwriting a destroyed key may leave bytes on the medium — tmpfs or hardware erasure for a physical guarantee"),
    "anchor.log.ok": ("Le reçu du registre de transparence se vérifie de bout en bout", "The transparency log's receipt verifies end to end"),
    "anchor.log.ko": ("Le reçu du registre ne se vérifie pas : %s", "The log's receipt does not verify: %s"),
    "anchor.rekor": ("Reçu du registre posé : %s (indice %s) — la clé du registre est épinglée", "Log receipt laid: %s (index %s) — the log's key is pinned"),
    "anchor.tsa.laid": ("Reçu de l'autorité de temps posé : %s — %s (racine épinglée, jeton éprouvé)", "Time authority receipt laid: %s — %s (root pinned, token proven)"),
    "anchor.tsa.unpinned": ("Reçu de l'autorité de temps consigné (%s) — %s : aucune racine épinglée, la confiance ne se présume pas — posez --tsa-root", "Time authority receipt recorded (%s) — %s: no pinned root, trust is not presumed — lay --tsa-root"),
    "identity.continuity.linked": ("Continuité d'identité : liée — chaque rotation est signée par la clef courante et précédée de son autorisation", "Identity continuity: linked — every rotation is signed by the current key and preceded by its authorization"),
    "identity.continuity.unlinked": ("Continuité d'identité : NON LIÉE — une rotation sans autorisation préalable, ou signée par une autre clef", "Identity continuity: UNLINKED — a rotation without prior authorization, or signed by another key"),
    "identity.continuity.revoked": ("Continuité d'identité : la clef courante s'est révoquée", "Identity continuity: the current key revoked itself"),
    "identity.continuity.none": ("Continuité d'identité : aucune entrée d'identité (journal d'avant la règle)", "Identity continuity: no identity entry (a journal from before the rule)"),
    "identity.verify.ok": ("La déclaration de rotation se vérifie de bout en bout, sans aucun secret", "The rotation statement verifies end to end, with no secret at all"),
    "identity.verify.ko": ("La déclaration de rotation ne se vérifie pas", "The rotation statement does not verify"),
    "anchor.tsa.ok": ("Le reçu de l'autorité de temps se vérifie de bout en bout", "The time authority's receipt verifies end to end"),
    "anchor.tsa.ko": ("Le reçu de l'autorité de temps ne se vérifie pas : %s", "The time authority's receipt does not verify: %s"),
    "import.done": ("%s entrées restaurées en un domicile neuf : %s", "%s entries restored into a fresh home: %s"),
    "proof.ok": ("Preuve d'inclusion de l'entrée %s écrite (%s hachages)", "Inclusion proof of entry %s written (%s hashes)"),
    "proof.ok.v": ("La preuve de l'entrée %s se vérifie", "The proof of entry %s verifies"),
    "proof.ko.v": ("La preuve de l'entrée %s ne se vérifie pas : %s", "The proof of entry %s does not verify: %s"),
    "doctor.perm": ("Le domicile %s est en %s : 0700 attendu", "The home %s is in %s: 0700 expected"),
    "doctor.seed": ("La graine de signature est en %s : 0600 attendu", "The signing seed is in %s: 0600 expected"),
    "error": ("Erreur : %s", "Error: %s"),
    "lang.unknown": ("Langue inconnue « %s » : fr ou en", "Unknown language '%s': fr or en"),
}


def detect_lang(explicit: str | None = None) -> str:
    """Langue demandée, sinon l'environnement, sinon fr."""
    lang = explicit or os.environ.get("TRIADE_LANG") or ""
    if not lang:
        lang = (os.environ.get("LC_ALL") or os.environ.get("LC_MESSAGES") or os.environ.get("LANG") or "")[:2]
    lang = lang.lower()
    return lang if lang in ("fr", "en") else "fr"


def t(key: str, lang: str = "fr", *args) -> str:
    """Message dans la langue demandée, repli sur l'autre langue, jamais la clé nue."""
    fr, en = CATALOG.get(key, (None, None))
    text = {"fr": fr, "en": en}.get(lang) or fr or en
    if text is None:
        return key
    try:
        return text % args if args else text
    except (TypeError, ValueError):
        return text


__all__ = ["CATALOG", "detect_lang", "t"]
