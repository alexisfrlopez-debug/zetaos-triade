# `pont-zeta/` — le pont entre Zeta et le cœur TRIADE · the bridge between Zeta and the TRIADE core

## Français

Deux fichiers, **les mêmes octets que ceux portés par l'application Zeta** (la parité se
vérifie par `pont-zeta/SHA256SUMS`) :

| Fichier | Rôle |
|---|---|
| `compagnon.js` | le compagnon : il sonde le binaire `triade-rs` (présent ? conforme à son épingle `SHA256SUMS` ?), garde en mémoire les repères du démarrage, les pousse au journal du cœur quand un domicile est fondé, et lit son verdict `verify`. Modules natifs de Node seulement ; `electron` est requis uniquement quand il est là (le processus utilitaire d'Electron). |
| `journal-triade.js` | le processus utilitaire : il lance le cœur sur sa ligne de commande publique (`--home DOMICILE append TYPE --stream FLUX --json …`, puis `verify`), dans l'ordre, et s'arrête au troisième refus. Il n'initialise **jamais** un domicile. |

**La règle d'approvisionnement.** Le binaire est servi s'il vit en
`<modules>/triade/triade-rs` (ou `triade-rs.exe` sous Windows) **et** si le fichier
`SHA256SUMS` posé à côté de lui porte une ligne `empreinte  nom` dont l'empreinte est la
sienne. Sans épingle, ou en écart d'empreinte, il est **REFUSÉ**, et l'écart est dit. Le
binaire doit donc provenir d'une parution `triade-rs-v*` de ce dépôt (chaîne
d'intégration, somme publiée) ou être construit depuis ces sources — jamais d'une pièce
jointe ni d'une copie de poste.

**Sans le cœur, le mode dégradé est le mode ordinaire** : rien ne se lance, la raison est
nommée (`compagnon-absent`). Aucune clé ne vit dans ces deux fichiers ; la clé publique du
domicile suffit au pont.

## English

Two files, **the same bytes the Zeta application ships** (parity is checked by
`pont-zeta/SHA256SUMS`):

| File | Role |
|---|---|
| `compagnon.js` | the companion: probes the `triade-rs` binary (present? conforming to its `SHA256SUMS` pin?), keeps the boot marks in memory, pushes them to the core's journal once a home is founded, and reads its `verify` verdict. Node built-ins only; `electron` is required only when present (Electron's utility process). |
| `journal-triade.js` | the utility process: runs the core through its public command line (`--home HOME append TYPE --stream STREAM --json …`, then `verify`), in order, and stops after the third refusal. It **never** initialises a home. |

**The sourcing rule.** The binary is served only if it lives at
`<modules>/triade/triade-rs` (or `triade-rs.exe` on Windows) **and** the `SHA256SUMS`
file next to it carries a `hash  name` line whose hash is its own. Without a pin, or on a
hash mismatch, it is **REFUSED**, and the gap is said. The binary must therefore come from
a `triade-rs-v*` release of this repository (integration chain, published sums) or be
built from these sources — never from an attachment or a copy from a workstation.

**Without the core, degraded mode is the ordinary mode**: nothing is launched, the reason
is named (`compagnon-absent`). No key lives in these two files; the home's public key is
all the bridge needs.
