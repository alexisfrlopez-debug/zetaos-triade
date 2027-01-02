"""messages — chaque refus se nomme, dans les deux langues · every refusal is named, in both languages.

Un code de refus est une chaîne neutre (`patch.touche_harnais`) : c'est lui que les épreuves lisent et que le
journal porte comme motif. Le texte humain existe en français et en anglais, avec le même nombre de paramètres
`%s` — une épreuve le tient. · A refusal code is a neutral string (`patch.touche_harnais`): it is what the trials
read and what the journal carries as a reason. The human text exists in French and in English with the same number
of `%s` parameters — a trial holds it.
"""

from __future__ import annotations

import os as _os, sys as _sys
_ICI_ = _os.path.dirname(_os.path.abspath(__file__))
if _ICI_ not in _sys.path:
    _sys.path.insert(0, _ICI_)

import re

CATALOG: dict[str, tuple[str, str]] = {
    # -- l'intention · the intent
    "intention.illisible": ("l'intention est illisible : %s", "the intent is unreadable: %s"),
    "intention.cible_absente": ("l'intention ne nomme aucune cible", "the intent names no target"),
    "intention.epreuves_absentes": ("l'intention ne porte aucun jeu d'épreuves gelé", "the intent carries no frozen trial set"),
    "intention.socle_absent": ("l'intention ne porte pas le socle d'origine de la cible", "the intent carries no original base of the target"),
    "intention.deja_ecrite": ("une intention de même identifiant est déjà au journal (entrée %s)", "an intent with the same identifier is already in the journal (entry %s)"),
    "intention.introuvable": ("l'intention %s n'est pas au journal", "intent %s is not in the journal"),
    "intention.deja_satisfaite": ("le socle d'origine réussit déjà toutes les épreuves : l'intention ne nomme aucun écart", "the original base already passes every trial: the intent names no gap"),
    # -- le patch · the patch
    "patch.hors_quota": ("la charge du patch (%s octets) dépasse le quota de %s octets : refus, sans contournement", "the patch payload (%s bytes) exceeds the %s-byte quota: refused, without workaround"),
    "patch.vide": ("le patch est vide", "the patch is empty"),
    "patch.hors_cible": ("le patch touche « %s », hors de la cible « %s »", "the patch touches \"%s\", outside the target \"%s\""),
    "patch.touche_harnais": ("le patch touche le harnais d'épreuves gelé « %s » : refus nommé", "the patch touches the frozen trial harness \"%s\": named refusal"),
    "patch.touche_intention": ("le patch touche l'intention « %s » : refus nommé", "the patch touches the intent \"%s\": named refusal"),
    "patch.touche_verdict": ("le patch touche la sortie du vérificateur « %s » : refus nommé", "the patch touches the verifier's output \"%s\": named refusal"),
    "patch.inapplicable": ("le patch ne s'applique pas : %s", "the patch does not apply: %s"),
    "patch.intention_inconnue": ("le patch cite une intention inconnue (entrée %s)", "the patch cites an unknown intent (entry %s)"),
    "patch.forme_inconnue": ("la forme du patch « %s » n'est pas reconnue", "the patch form \"%s\" is not recognised"),
    "patch.modele_indetiquete": ("le patch ne dit pas quel modèle l'a produit", "the patch does not say which model produced it"),
    "patch.factice_indetiquete": ("une sortie de générateur factice se dit « factice » : ici elle ne l'est pas", "a fake generator's output is said \"fake\": here it is not"),
    # -- le point d'inférence distant · the distant inference point
    "colab.config_invalide": ("la voie Colab s'écrit %s : URL, modèle, clé publique de run (64 hex ou @fichier), empreinte épinglée", "the Colab route is written %s: URL, model, run public key (64 hex or @file), pinned fingerprint"),
    "colab.jeton_refuse": ("le point d'accès distant refuse le jeton (HTTP %s) : refus nommé, consigné", "the distant endpoint refuses the token (HTTP %s): named refusal, recorded"),
    "colab.quota_epuise": ("le quota distant est épuisé (HTTP %s) : refus nommé, consigné", "the distant quota is exhausted (HTTP %s): named refusal, recorded"),
    "colab.session_coupee": ("la session distante s'est coupée en pleine génération (%s) : rien n'est proposé, la reprise se fait depuis le journal", "the distant session was cut mid-generation (%s): nothing is proposed, resumption happens from the journal"),
    "colab.vm_recyclee": ("la machine distante a été recyclée en plein run (run %s lu, run %s attesté) : refus nommé, reprise depuis les empreintes", "the distant machine was recycled mid-run (run %s read, run %s attested): named refusal, resumption from the fingerprints"),
    "colab.manifeste_invalide": ("le manifeste de run distant est mal signé, illisible ou ne correspond pas à la réponse (%s)", "the distant run manifest is badly signed, unreadable or does not match the answer (%s)"),
    "colab.modele_non_epingle": ("le modèle servi (%s) n'est pas le modèle épinglé (%s) : refus nommé", "the served model (%s) is not the pinned model (%s): named refusal"),
    # -- l'exécuteur confiné · the confined executor
    "bac.harnais_divergent": ("l'empreinte du harnais observée dans l'environnement d'exécution (%s) diverge de celle de l'intention (%s) : refus nommé", "the harness fingerprint observed in the execution environment (%s) differs from the intent's (%s): named refusal"),
    "bac.vm_indisponible": ("la VM d'exécution via le relais n'est pas joignable (%s) : refus nommé, jamais d'exécution nue sur l'hôte", "the execution VM through the relay is unreachable (%s): named refusal, never naked execution on the host"),
    # -- la boucle · the loop
    "boucle.essai_refuse": ("l'essai %s a été refusé avant proposition (%s) : la chaîne est intacte, l'essai suivant reprend", "attempt %s was refused before proposal (%s): the chain is intact, the next attempt resumes"),
    "verdict.sans_patch": ("aucun patch en file ne porte l'identifiant %s", "no queued patch carries the identifier %s"),
    "verdict.patch_autre": ("le verdict rendu pour le patch %s est présenté pour le patch %s : échange nommé", "the verdict given for patch %s is presented for patch %s: swap named"),
    "verdict.intention_autre": ("le verdict rendu pour l'intention %s est présenté pour l'intention %s", "the verdict given for intent %s is presented for intent %s"),
    "verdict.deja_pose": ("un verdict est déjà en file pour le patch %s", "a verdict is already queued for patch %s"),
    "epreuves.illisible": ("le jeu d'épreuves gelé est illisible ou vide : %s", "the frozen trial set is unreadable or empty: %s"),
    "epreuves.delai": ("les épreuves ont dépassé le délai de %s s", "the trials exceeded the %s s time limit"),
    "epreuves.echec": ("les épreuves gelées échouent (%s réussites, %s échecs)", "the frozen trials fail (%s passed, %s failed)"),
    # -- le bac · the sandbox
    "bac.absent": ("aucun bac d'exécution disponible (bubblewrap ou espace de noms utilisateur) : jamais d'exécution nue sur l'hôte", "no execution sandbox available (bubblewrap or a user namespace): never naked execution on the host"),
    "bac.defaut": ("le bac d'exécution a échoué : %s", "the execution sandbox failed: %s"),
    # -- le jugement · the judgement
    "jugement.motif_manquant": ("un refus du porteur exige un motif", "a bearer's refusal requires a reason"),
    "jugement.sans_verdict": ("le patch %s n'a pas encore de verdict : le porteur attend", "patch %s has no verdict yet: the bearer waits"),
    "jugement.signataire_absent": ("le mode à deux clés exige la clé du signataire distinct", "two-key mode requires the distinct signer's key"),
    "jugement.signataire_requis": ("un signataire distinct est inscrit : aucune acceptation sans sa contresignature (--deux-cles --signataire)", "a distinct signer is registered: no acceptance without its countersignature (--deux-cles --signataire)"),
    # -- l'ancrage et l'extrait · anchoring and the extract
    "ancrage.conserves_manquant": ("ancrage public refusé : la remise des clés de la démo n'est pas confirmée par CONSERVÉ", "public anchoring refused: the handover of the demo keys is not acknowledged by CONSERVÉ"),
    "ancrage.non_scelle": ("rien à ancrer : aucun registre ni autorité de temps demandé, ou le segment actif n'est pas scellé", "nothing to anchor: no log nor time authority asked, or the active segment is not sealed"),
    "ancrage.racine_manquante": ("aucune racine d'autorité de temps épinglée : jamais présumée", "no pinned time-authority root: never presumed"),
    "extrait.non_scelle": ("l'entrée %s n'est pas dans un segment scellé : sceller d'abord", "entry %s is not in a sealed segment: seal first"),
    "extrait.vide": ("le journal ne porte aucune boucle à extraire", "the journal holds no loop to extract"),
    # -- le modèle · the model
    "modele.point_acces": ("le point d'accès du modèle est injoignable : %s", "the model endpoint is unreachable: %s"),
    "modele.reponse_inattendue": ("le point d'accès a répondu HTTP %s", "the endpoint answered HTTP %s"),
    "modele.jeton_absent": ("la clé du modèle manque dans l'environnement %s", "the model key is missing from the environment %s"),
    "modele.sortie_illisible": ("la sortie du modèle ne contient aucun bloc de code lisible", "the model's output holds no readable code block"),
    "modele.config_invalide": ("la configuration du modèle est invalide : %s", "the model configuration is invalid: %s"),
    # -- la vérification par un tiers · third-party verification
    "tiers.sommes_divergentes": ("SHA256SUMS : %s", "SHA256SUMS: %s"),
    "tiers.cle_absente": ("la clé publique de démonstration manque à l'extrait", "the demo public key is missing from the extract"),
    "tiers.preuve_absente": ("la preuve « %s » manque à l'extrait", "proof \"%s\" is missing from the extract"),
    "tiers.preuve_invalide": ("la preuve « %s » ne se vérifie pas : %s", "proof \"%s\" does not verify: %s"),
    "tiers.type_inattendu": ("l'entrée %s est de type « %s », « %s » attendu", "entry %s has type \"%s\", \"%s\" expected"),
    "tiers.agent_inconnu": ("l'agent « %s » n'est pas inscrit au journal de l'extrait", "agent \"%s\" is not registered in the extract's journal"),
    "tiers.signature_agent_invalide": ("la signature de proposition de l'agent « %s » ne se vérifie pas à sa clé inscrite", "agent \"%s\"'s proposal signature does not verify at its registered key"),
    "tiers.chaine_rompue": ("la chaîne des empreintes est rompue : %s", "the chain of fingerprints is broken: %s"),
    "tiers.recu_absent": ("aucun reçu d'ancrage dans l'extrait : la vérification (d) ne peut pas être faite", "no anchoring receipt in the extract: check (d) cannot be made"),
    "tiers.recu_invalide": ("le reçu « %s » ne se vérifie pas : %s", "receipt \"%s\" does not verify: %s"),
    "tiers.recu_autre_manifeste": ("le reçu « %s » horodate un autre manifeste que celui des preuves", "receipt \"%s\" stamps a manifest other than the proofs' one"),
    "tiers.racine_non_epinglee": ("la racine d'autorité de temps de l'extrait n'est pas la racine épinglée attendue (%s)", "the extract's time-authority root is not the expected pinned root (%s)"),
    "tiers.rust_absent": ("le binaire triade-rs manque : la vérification hors ligne du reçu Rekor l'exige (--triade-rs CHEMIN)", "the triade-rs binary is missing: offline verification of the Rekor receipt requires it (--triade-rs PATH)"),
    "tiers.mauvais_usage": ("usage : %s", "usage: %s"),
    # -- les actes de la boucle, dits · the loop's acts, told
    "boucle.init": ("domicile de démonstration initialisé : %s", "demo home initialised: %s"),
    "boucle.inscrit": ("agent « %s » inscrit au journal (acte %s)", "agent \"%s\" registered in the journal (act %s)"),
    "boucle.intention_ecrite": ("intention %s écrite au journal : entrée %s, empreinte %s", "intent %s written to the journal: entry %s, fingerprint %s"),
    "boucle.patch_propose": ("patch proposé par « %s » : identifiant %s (essai %s)", "patch proposed by \"%s\": identifier %s (attempt %s)"),
    "boucle.patch_refuse_entree": ("le patch n'entre pas en file : %s", "the patch does not enter the queue: %s"),
    "boucle.verdict_propose": ("verdict proposé par « %s » : identifiant %s — %s", "verdict proposed by \"%s\": identifier %s — %s"),
    "boucle.verdict_ok": ("épreuves réussies : %s sur %s", "trials passed: %s of %s"),
    "boucle.verdict_ko": ("épreuves en échec : %s sur %s", "trials failed: %s of %s"),
    "boucle.verdict_refus": ("refus nommé : %s", "named refusal: %s"),
    "boucle.jugement": ("jugement du porteur sur le patch %s : %s", "the bearer's judgement on patch %s: %s"),
    "boucle.accepte": ("accepté (entrée %s, acte %s)", "accepted (entry %s, act %s)"),
    "boucle.refuse": ("refusé — %s (acte %s)", "refused — %s (act %s)"),
    "boucle.deux_cles": ("contresigné par le signataire distinct « %s » — deux clés ≠ deux humains", "countersigned by the distinct signer \"%s\" — two keys ≠ two humans"),
    "boucle.scelle": ("segment %s scellé : manifeste %s", "segment %s sealed: manifest %s"),
    "boucle.ancree": ("ancre %s posée : %s", "%s anchor laid: %s"),
    "boucle.extrait": ("extrait public écrit : %s (%s fichiers)", "public extract written: %s (%s files)"),
    "boucle.boucle_verte": ("boucle complète : intention %s → patch %s → verdict %s, preuve vérifiée par un tiers", "complete loop: intent %s → patch %s → verdict %s, proof verified by a third party"),
    "boucle.boucle_rouge": ("boucle interrompue à l'étape « %s » : %s", "loop interrupted at step \"%s\": %s"),
    "tiers.vert": ("vérification d'un tiers : VERTE — %s contrôles", "third-party verification: GREEN — %s checks"),
    "tiers.rouge": ("vérification d'un tiers : ROUGE", "third-party verification: RED"),
}

_CODES = re.compile(r"%(?:s|d)")


class Refus(Exception):
    """Un refus nommé : le code voyage, le texte se dit dans la langue demandée · a named refusal: the code travels, the text is told in the requested language."""

    def __init__(self, code: str, *args, lang: str = "fr"):
        if code not in CATALOG:
            raise ValueError("unknown message code: %s" % code)
        # `Exception.args` est réécrit par `__init__` : les arguments du message vivent sous leur propre nom
        # `Exception.args` is rewritten by `__init__`: the message's arguments live under their own name
        self.code, self.arguments, self.lang = code, args, lang
        super().__init__(texte(code, lang, *args))

    def motif(self, lang: str | None = None) -> str:
        """Le motif à porter au journal (le code, puis le texte), borné à MOTIF_MAX · the reason to carry to the journal (the code, then the text), bounded to MOTIF_MAX."""
        from constantes import MOTIF_MAX
        s = "%s · %s" % (self.code, texte(self.code, lang or self.lang, *self.arguments))
        return s if len(s) <= MOTIF_MAX else s[: MOTIF_MAX - 1] + "…"


def texte(code: str, lang: str = "fr", *args) -> str:
    """Le message dans la langue demandée ; repli sur l'autre langue, jamais la clé nue · the message in the requested language; fallback to the other language, never the bare key."""
    fr, en = CATALOG.get(code, (None, None))
    s = {"fr": fr, "en": en}.get(lang) or fr or en
    if s is None:
        return code
    try:
        return s % args if args else s
    except (TypeError, ValueError):
        return s


__all__ = ["CATALOG", "Refus", "texte"]
