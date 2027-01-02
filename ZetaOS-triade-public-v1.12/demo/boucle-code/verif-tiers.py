"""verif-tiers — la vérification par un tiers, depuis le seul extrait public · third-party verification, from the public extract alone.

    python3 -I verif-tiers.py EXTRAIT [--triade-rs CHEMIN] [--tsa-racine-empreinte SHA256] [--lang fr|en] [--sans-ancres] [--sans-rust]

Sans domicile, sans secret, sans accès au dépôt privé. Cinq familles de contrôles, chacune nommée ; tout écart vaut un code
de sortie non nul. · No home, no secret, no access to the private repository. Five families of checks, each named; any
deviation yields a non-zero exit code.

  (a) la preuve d'inclusion de l'intention (`code.intention`) se vérifie à la clé publique publiée ;
      the intent's inclusion proof (`code.intention`) verifies at the published public key;
  (b) l'acte contresigné du patch : inclusion, puis la signature de PROPOSITION du générateur recalculée à sa clé inscrite
      au journal — l'entrée acceptée est bien celle que l'agent a signée ;
      the patch's countersigned act: inclusion, then the generator's PROPOSAL signature recomputed at its journal-registered
      key — the accepted entry is the very one the agent signed;
  (c) l'acte contresigné du verdict, de même à la clé de l'exécuteur ;
      the verdict's countersigned act, likewise at the executor's key;
  (d) les reçus hors ligne : Rekor par `triade-rs verify-receipt` (clé du registre épinglée dans l'extrait), l'autorité de
      temps par la racine ÉPINGLÉE dont l'empreinte est attendue — jamais présumée ; et chaque reçu horodate LE manifeste des preuves ;
      the offline receipts: Rekor through `triade-rs verify-receipt` (the log key pinned in the extract), the time authority
      through the PINNED root whose fingerprint is expected — never presumed; and every receipt stamps THE proofs' manifest;
  (e) la chaîne des empreintes : intention (entrée, empreinte) → patch (identifiant et signature de proposition, empreinte de
      la charge) → verdict → entry_seq des actes ;
      the chain of fingerprints: intent (entry, fingerprint) → patch (proposal identifier and signature, payload fingerprint)
      → verdict → the acts' entry_seq;

Codes de sortie · exit codes : 0 verte · green ; 1 rouge (écart nommé · named deviation) ; 2 usage ; 3 non vérifiée
(contrôles sautés par un drapeau explicite · checks skipped by an explicit flag).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

ICI = os.path.dirname(os.path.abspath(__file__))
for _chemin in (os.path.abspath(os.path.join(ICI, "..", "..", "triade")), ICI):
    if _chemin not in sys.path:
        sys.path.insert(0, _chemin)

from triade import proposals as pr                     # noqa: E402
from triade.journal import Journal, canonical_json     # noqa: E402

from constantes import TYPE_INTENTION, TYPE_PATCH, TYPE_VERDICT, SCHEMA_INTENTION, SCHEMA_PATCH, SCHEMA_VERDICT  # noqa: E402
from messages import Refus, texte                      # noqa: E402

RACINE_FREESA_ATTENDUE = "a6379e7cecc05faa3cbf076013d745e327bbbaa38c0b9af22469d4701d18aabc"   # la racine publiée du projet · the project's published root


class Ecarts:
    def __init__(self, lang: str):
        self.lang, self.items, self.non_verifies = lang, [], []

    def rouge(self, code: str, *args) -> None:
        self.items.append({"code": code, "detail": texte(code, self.lang, *args)})


def _charger(dossier: str, nom: str, ecarts: Ecarts) -> dict | None:
    p = os.path.join(dossier, nom)
    if not os.path.exists(p):
        ecarts.rouge("tiers.preuve_absente", nom)
        return None
    with open(p, encoding="utf-8") as fh:
        return json.load(fh)


def verifier(dossier: str, *, lang: str = "fr", triade_rs: str | None = None, racine_attendue: str | None = RACINE_FREESA_ATTENDUE,
             sans_ancres: bool = False, sans_rust: bool = False) -> dict:
    dossier = os.path.abspath(dossier)
    ecarts = Ecarts(lang)
    controles = 0

    # -- les sommes d'abord : un octet altéré se nomme ici · the sums first: an altered byte is named here
    sommes = os.path.join(dossier, "SHA256SUMS.txt")
    if not os.path.exists(sommes):
        ecarts.rouge("tiers.sommes_divergentes", "SHA256SUMS.txt " + texte("tiers.preuve_absente", lang, "").split(": ", 1)[-1][:60])
    else:
        vus, mauvais = set(), []
        for ligne in open(sommes, encoding="utf-8"):
            if not ligne.strip():
                continue
            somme, nom = ligne.rstrip("\n").split("  ", 1)
            vus.add(nom)
            f = os.path.join(dossier, nom)
            if not os.path.exists(f) or hashlib.sha256(open(f, "rb").read()).hexdigest() != somme:
                mauvais.append(nom)
        for f in Path(dossier).rglob("*"):
            if f.is_file() and f.name != "SHA256SUMS.txt" and f.relative_to(dossier).as_posix() not in vus:
                mauvais.append("+ " + f.relative_to(dossier).as_posix())
        controles += 1
        if mauvais:
            ecarts.rouge("tiers.sommes_divergentes", ", ".join(mauvais[:5]))

    manifeste = _charger(dossier, "extrait.json", ecarts)
    cle_fichier = os.path.join(dossier, "cle-publique-demo.hex")
    if not os.path.exists(cle_fichier):
        ecarts.rouge("tiers.cle_absente")
        return _rendre(ecarts, controles, dossier)
    cle_hex = open(cle_fichier, encoding="utf-8").read().strip()
    cle = bytes.fromhex(cle_hex)
    if manifeste is None:
        return _rendre(ecarts, controles, dossier)

    def preuve(nom: str, type_attendu: str | None = None) -> dict | None:
        nonlocal controles
        p = _charger(dossier, nom, ecarts)
        if p is None:
            return None
        rep = Journal.verify_proof(p, cle)
        controles += 1
        if not rep.ok:
            ecarts.rouge("tiers.preuve_invalide", nom, "; ".join(rep.errors))
            return None
        e = p["entry"]
        if type_attendu and e.get("type") != type_attendu:
            ecarts.rouge("tiers.type_inattendu", e.get("seq"), e.get("type"), type_attendu)
            return None
        return p

    # -- les agents inscrits · the registered agents
    cles_agents: dict[str, str] = {}
    for nom, a in manifeste.get("agents", {}).items():
        p = preuve(a["preuve"], pr.ACT_REGISTERED)
        if p and p["entry"]["payload"].get("agent") == nom:
            cles_agents[nom] = p["entry"]["payload"]["pubkey"]

    def acte(nom: str, entree: dict) -> dict | None:
        """(b)/(c) : l'acte contresigné se vérifie et se relie à l'entrée par la signature de proposition recalculée · the countersigned act verifies and binds to the entry through the recomputed proposal signature."""
        nonlocal controles
        p = preuve(nom, pr.ACT_COUNTERSIGNED)
        if p is None:
            return None
        a = p["entry"]["payload"]
        agent = a.get("agent")
        if agent not in cles_agents:
            ecarts.rouge("tiers.agent_inconnu", str(agent))
            return None
        if a.get("entry_seq") != entree["seq"] or a.get("type") != entree["type"] or a.get("stream") != entree["stream"]:
            ecarts.rouge("tiers.chaine_rompue", "entry_seq %s ≠ %s · %s" % (a.get("entry_seq"), entree["seq"], nom))
            return None
        # la proposition reconstruite depuis l'acte et l'entrée acceptée : les sept champs signés, puis la signature de l'acte
        # the proposal rebuilt from the act and the accepted entry: the seven signed fields, then the act's signature
        proposition = {"schema": pr.SCHEMA, "agent": agent, "seq": a["pseq"], "nonce": a["nonce"], "type": a["type"], "stream": a["stream"], "payload": entree["payload"]}
        controles += 1
        if pr.proposal_id(proposition) != a.get("id") or not pr.check_signature({**proposition, "sig": a["sig"]}, cles_agents[agent]):
            ecarts.rouge("tiers.signature_agent_invalide", agent)
            return None
        return a

    manifeste_hash: set[str] = set()
    chaines_vues: list[list[str]] = []
    boucles = 0
    for it in manifeste.get("intentions", []):
        pi = preuve(it["preuve"], TYPE_INTENTION)
        if pi is None:
            continue
        ei = pi["entry"]
        manifeste_hash.add(pi["manifest"]["hash"])
        chaines_vues.append(pi["manifest_chain"])
        if ei["payload"].get("schema") != SCHEMA_INTENTION or ei["payload"].get("id") != it["id"] or ei["hash"] != it["hash"]:
            ecarts.rouge("tiers.chaine_rompue", "intention %s · intent" % it["id"])
        for essai in it.get("essais", []):
            if "patch" not in essai:
                continue
            pp = preuve(essai["patch"]["preuve"], TYPE_PATCH)
            if pp is None:
                continue
            ep = pp["entry"]
            manifeste_hash.add(pp["manifest"]["hash"])
            # (e) intention → patch · intent → patch
            if ep["payload"].get("schema") != SCHEMA_PATCH or ep["payload"].get("intention_id") != it["id"] \
                    or ep["payload"].get("intention_seq") != ei["seq"] or ep["payload"].get("intention_hash") != ei["hash"]:
                ecarts.rouge("tiers.chaine_rompue", "intention → patch %s · intent → patch" % essai["patch"]["id"])
            if not isinstance(ep["payload"].get("modele"), dict) or not ep["payload"]["modele"].get("id"):
                ecarts.rouge("tiers.chaine_rompue", "patch %s sans identité de modèle · patch without model identity" % essai["patch"]["id"])
            # (b) l'acte du patch · the patch's act
            a_patch = acte(essai["patch"]["acte_preuve"], ep) if essai.get("decision") == "accepte" else None
            if essai.get("decision") == "accepte" and a_patch is None:
                continue
            if a_patch is not None and (a_patch["agent"] != "generateur" or a_patch["id"] != essai["patch"]["id"]):
                ecarts.rouge("tiers.chaine_rompue", "acte du patch %s · patch act" % essai["patch"]["id"])
            v = essai.get("verdict")
            if v is None:
                continue
            if "patch" not in essai:
                # un essai refusé : le verdict se lie à l'acte de refus du patch (identifiant et signature de proposition)
                # a refused attempt: the verdict binds to the patch's refusal act (proposal identifier and signature)
                pv0 = preuve(v["preuve"], TYPE_VERDICT)
                if pv0 is not None:
                    ev0 = pv0["entry"]["payload"]
                    acts = [preuve(r["refus_preuve"], pr.ACT_REJECTED) for r in essai.get("refus", [])]
                    acts = [a for a in acts if a]
                    controles += 1
                    if not acts or not any(a["entry"]["payload"].get("id") == ev0.get("patch_id") and a["entry"]["payload"].get("sig") == ev0.get("patch_sig")
                                           and a["entry"]["payload"].get("agent") in cles_agents for a in acts):
                        ecarts.rouge("tiers.chaine_rompue", "refus → verdict %s · refusal → verdict" % v["id"])
                    elif ev0.get("intention_seq") != ei["seq"] or ev0.get("intention_hash") != ei["hash"]:
                        ecarts.rouge("tiers.chaine_rompue", "intention → verdict %s · intent → verdict" % v["id"])
                continue
            pv = preuve(v["preuve"], TYPE_VERDICT)
            if pv is None:
                continue
            ev = pv["entry"]
            manifeste_hash.add(pv["manifest"]["hash"])
            # (e) patch → verdict · patch → verdict
            attendu = {"patch_id": a_patch["id"] if a_patch else essai["patch"]["id"], "patch_sig": a_patch["sig"] if a_patch else essai["patch"].get("sig"),
                       "intention_seq": ei["seq"], "intention_hash": ei["hash"]}
            empreinte_charge = hashlib.sha256(canonical_json(ep["payload"]).encode("utf-8")).hexdigest()
            if ev["payload"].get("schema") != SCHEMA_VERDICT or any(ev["payload"].get(k) != x for k, x in attendu.items()) \
                    or ev["payload"].get("patch_sha256") != empreinte_charge:
                ecarts.rouge("tiers.chaine_rompue", "patch → verdict %s · patch → verdict" % v["id"])
            # (c) l'acte du verdict · the verdict's act
            if essai.get("decision") == "accepte":
                a_verdict = acte(v["acte_preuve"], ev)
                if a_verdict is not None:
                    boucles += 1
            for r in essai.get("refus", []):
                preuve(r["refus_preuve"], pr.ACT_REJECTED)
    if boucles == 0:
        ecarts.rouge("tiers.chaine_rompue", "aucune boucle complète (patch et verdict contresignés) · no complete loop (patch and verdict countersigned)")
    # les preuves tombent sous plusieurs segments scellés : une seule chaîne de manifestes, sans fourche
    # the proofs fall under several sealed segments: one manifest chain, without a fork
    chaines = sorted(chaines_vues, key=len)
    if chaines:
        ref = chaines[-1]
        for c in chaines[:-1]:
            if ref[: len(c)] != c:
                ecarts.rouge("tiers.chaine_rompue", "plusieurs chaînes de manifestes · several manifest chains")
        controles += 1
    for nom in manifeste.get("refus_non_relies", []):
        preuve(nom, pr.ACT_REJECTED)

    # -- (d) les reçus, hors ligne · the receipts, offline
    ancres = manifeste.get("ancres", [])
    if not ancres:
        if sans_ancres:
            ecarts.non_verifies.append("tiers.recu_absent")
        else:
            ecarts.rouge("tiers.recu_absent")
    # chaque manifeste de la chaîne doit être couvert par un reçu ; chaque reçu horodate un manifeste de la chaîne
    # every manifest of the chain must be covered by a receipt; every receipt stamps a manifest of the chain
    manifestes_attendus = set(chaines[-1]) if chaines_vues else set()
    couverts: set[str] = set()
    binaire = _trouver_triade_rs(triade_rs, dossier)
    for nom in ancres:
        r = _charger(dossier, nom, ecarts)
        if r is None:
            continue
        if r.get("manifest_hash") in manifestes_attendus:
            couverts.add(r["manifest_hash"])
        else:
            ecarts.rouge("tiers.recu_autre_manifeste", nom)
        if "/rekor/" in nom:
            if binaire is None:
                if sans_rust:
                    ecarts.non_verifies.append("tiers.rust_absent")
                    continue
                ecarts.rouge("tiers.rust_absent")
                continue
            p = subprocess.run([binaire, "verify-receipt", "--receipt", os.path.join(dossier, nom)], capture_output=True, text=True)
            try:
                res = json.loads(p.stdout)
            except ValueError:
                res = {"ok": False, "unverified": [p.stderr.strip()[-200:]]}
            controles += 1
            if p.returncode != 0 or not res.get("ok") or res.get("unverified"):
                ecarts.rouge("tiers.recu_invalide", nom, "; ".join(res.get("errors") or res.get("unverified") or ["code %s" % p.returncode]))
        elif "/tsa/" in nom:
            racine_p = os.path.join(dossier, manifeste.get("tsa_racine", "ancres/tsa-racine.pem"))
            if not os.path.exists(racine_p):
                ecarts.rouge("tiers.racine_non_epinglee", racine_attendue or "—")
                continue
            from triade.anchor import load_certs, tsa_verify
            empreintes = [hashlib.sha256(der).hexdigest() for der in load_certs(racine_p)]
            if racine_attendue and racine_attendue not in empreintes:   # l'empreinte publiée est celle du certificat DER · the published fingerprint is the DER certificate's
                ecarts.rouge("tiers.racine_non_epinglee", racine_attendue)
                continue
            try:
                res = tsa_verify(r, r.get("manifest_hash"), load_certs(racine_p))
            except Exception as exc:                                     # un jeton illisible se nomme, ne lève pas · an unreadable token is named, not raised
                res = {"ok": False, "errors": ["jeton illisible · unreadable token: %s" % type(exc).__name__]}
            controles += 1
            if not res.get("ok") or res.get("unverified"):
                ecarts.rouge("tiers.recu_invalide", nom, "; ".join(res.get("errors") or res.get("unverified") or []))

    if ancres and manifestes_attendus - couverts:
        ecarts.rouge("tiers.recu_absent", "manifestes sans reçu · manifests without receipt: %d" % len(manifestes_attendus - couverts))
    return _rendre(ecarts, controles, dossier, boucles=boucles)


def _trouver_triade_rs(explicite: str | None, dossier: str) -> str | None:
    if explicite:
        return explicite if os.path.exists(explicite) else None
    for c in (shutil.which("triade-rs"), os.path.join(ICI, "..", "..", "triade-rs", "target", "release", "triade-rs"),
              os.path.join(dossier, "triade-rs"), os.path.join(dossier, "triade-rs", "target", "release", "triade-rs")):
        if c and os.path.exists(c) and os.access(c, os.X_OK):
            return c
    return None


def _rendre(ecarts: Ecarts, controles: int, dossier: str, boucles: int = 0) -> dict:
    vert = not ecarts.items
    print(texte("tiers.vert" if vert else "tiers.rouge", ecarts.lang, controles), file=sys.stderr)
    for x in ecarts.items:
        print("  [ROUGE] %s — %s" % (x["code"], x["detail"]), file=sys.stderr)
    for n in ecarts.non_verifies:
        print("  [NON VÉRIFIÉ · UNVERIFIED] %s" % n, file=sys.stderr)
    return {"ok": vert, "controles": controles, "boucles_completes": boucles, "ecarts": ecarts.items, "non_verifies": ecarts.non_verifies, "extrait": dossier,
            "code": 0 if vert and not ecarts.non_verifies else (3 if vert else 1)}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="verif-tiers", description="vérifie une boucle depuis le seul extrait public · verifies a loop from the public extract alone")
    p.add_argument("extrait")
    p.add_argument("--lang", choices=("fr", "en"), default=os.environ.get("TRIADE_LANG", "fr"))
    p.add_argument("--triade-rs", help="le binaire du cœur Rust (verify-receipt, hors ligne) · the Rust core binary (verify-receipt, offline)")
    p.add_argument("--tsa-racine-empreinte", default=RACINE_FREESA_ATTENDUE, help="l'empreinte SHA-256 attendue de la racine d'autorité de temps · the expected SHA-256 fingerprint of the time-authority root")
    p.add_argument("--sans-ancres", action="store_true", help="extrait sans reçus : le contrôle (d) se dit non vérifié (code 3) · extract without receipts: check (d) is said unverified (code 3)")
    p.add_argument("--sans-rust", action="store_true", help="sans triade-rs : le reçu Rekor se dit non vérifié (code 3) · without triade-rs: the Rekor receipt is said unverified (code 3)")
    a = p.parse_args(argv)
    if not os.path.isdir(a.extrait):
        print(texte("tiers.mauvais_usage", a.lang, "verif-tiers EXTRAIT"), file=sys.stderr)
        return 2
    r = verifier(a.extrait, lang=a.lang, triade_rs=a.triade_rs, racine_attendue=a.tsa_racine_empreinte or None, sans_ancres=a.sans_ancres, sans_rust=a.sans_rust)
    print(json.dumps(r, sort_keys=True, ensure_ascii=False, indent=1))
    return r["code"]


if __name__ == "__main__":
    sys.exit(main())
