# REPRODUCTION — construire, vérifier, éprouver · build, verify, test

*(bilingue ; en cas de divergence, la version française prévaut · bilingual; should the two versions diverge, the French version prevails)*

## Français

### De quoi il s'agit

Que quiconque puisse, **sans rien demander à personne**, refaire ce que nous avons fait :
construire le cœur `triade-rs` depuis les sources publiques, vérifier un binaire téléchargé
contre la somme publiée, jouer les mêmes tests que les nôtres — et obtenir les mêmes
verdicts. Les pièces de ce dossier (`pont-zeta/`, `tests-zeta/`) et la chaîne
d'intégration (`.github/workflows/triade-rs.yml`, à la racine du dépôt) existent pour ça.
Les fichiers du pont sont **les mêmes octets** que ceux de l'application Zeta :
`pont-zeta/SHA256SUMS` en fait la preuve, à contrôler avec `sha256sum -c SHA256SUMS`.

### Les entrées, épinglées

| Entrée | Épingle |
|---|---|
| Les sources | ce dépôt, commit `224aa2e441efea84fc201cc313a4a9544514f9e8`, dossier `ZetaOS-triade-public-v1.12/triade-rs` (`triade-rs` 0.3.0, Apache-2.0) |
| Les dépendances | `triade-rs/Cargo.lock`, imposé par `--locked` (un verrou périmé fait échouer la construction : c'est voulu) |
| La chaîne d'outil | **`rustc 1.101.0`** (4fe83d837, 2026-12-22) et `cargo 1.101.0` — la valeur de `CHAINE_RUST` dans la chaîne d'intégration. Le crate déclare 1,75 comme minimum ; la chaîne épinglée, elle, est une seule |
| Les drapeaux | `CARGO_INCREMENTAL=0`, `RUSTFLAGS="--remap-path-prefix=<dossier>=."` (aucun chemin de la machine dans le binaire) ; le profil `release` du crate : LTO, `codegen-units = 1`, `panic = "abort"`, `strip` |

### Construire

```bash
cd ZetaOS-triade-public-v1.12/triade-rs
export CARGO_INCREMENTAL=0 RUSTFLAGS="--remap-path-prefix=$PWD=."
cargo build --release --locked        # → target/release/triade-rs (ou triade-rs.exe sous Windows)
cargo test --locked                   # les épreuves du crate
./target/release/triade-rs conformity --vectors ../conformity/vectors
```

### Ce que nous avons mesuré ici (Linux x86_64, bac de deux processeurs, le 2027-01-03)

| Étape | Résultat |
|---|---|
| `cargo build --release --locked` | 130 s ; binaire de 5 785 152 octets ; sha256 `0c1a8178d9e139f4229c1a7a789e0f41736047069cef07a50a1979e15af9b50d` |
| `cargo test --locked` | toutes les épreuves vertes, 0 échec |
| `conformity --vectors ../conformity/vectors` | `{"adversarial":24,"failures":[],"frozen":42,"held":77,"identity":11,"ok":true,"total":77}` |
| `verify --home conformity/fixtures/identity/linked-genesis` (lecture seule) | « journal intègre · journal intact », aucune erreur |
| `verify --home conformity/fixtures/identity/linked-journal-altered` (lecture seule) | « journal altéré · journal altered », six écarts nommés |
| `node tests-zeta/test-pont-zeta.js` (faux moteur seul) | `TEST_PONT_OK` |
| le même, avec `TRIADE_RS` et `TRIADE_RS_SUMS` (le vrai binaire) | `TEST_PONT_OK` : épingle publiée « conforme », épingle fausse « REFUSÉ (écart dit) » |

**Ce que « reproductible » veut dire ici — ni plus, ni moins.**

- *La parité fonctionnelle est exigée et se vérifie* : au même commit, à la même chaîne,
  `cargo test`, la conformité et le test du pont rendent les mêmes verdicts. C'est le sens
  de « les tests externes dans les mêmes conditions que les tests internes ».
- *L'identité d'octets se constate, elle ne se présume pas.* Linux : deux constructions depuis une cible nettoyée, à la même chaîne, sur cette machine, ont
  rendu **le même octet** (sha256 `0c1a8178…9b50d`, en 130 s puis 83 s). Constaté ici, entre ces
  deux constructions — pas généralisé à d'autres machines, que personne ici n'a essayées..
  Windows : le binaire de ce bac n'a pas été construit (aucune chaîne Windows ici) ; il naît
  de la chaîne d'intégration, et son identité d'octets entre machines n'est **pas
  revendiquée** (les exécutables Windows portent l'heure de l'éditeur de liens) — sa somme
  publiée, elle, est celle de la pièce que vous téléchargez.
- Une somme différente de la nôtre n'est donc pas, à elle seule, une faute : sur une autre
  machine ou une autre chaîne, un binaire différent est attendu. Ce qui ne se négocie pas :
  les verdicts des tests, et la conformité de la somme **publiée** à la pièce **téléchargée**.

### Se procurer le binaire — la voie qui compte

Le binaire que Zeta sert doit venir d'une **parution `triade-rs-v*`** de ce dépôt (construite
par la chaîne d'intégration, qui joint `triade-rs`, `triade-rs.exe` et `SHA256SUMS`), ou
être construit depuis ces sources. Jamais d'une pièce jointe, jamais d'une copie de poste.

```bash
sha256sum -c SHA256SUMS --ignore-missing        # Linux : la ligne de SA plateforme doit être « OK »
```

Sous Windows, `Get-FileHash -Algorithm SHA256 triade-rs.exe` rend la même empreinte que la
ligne `triade-rs.exe` du fichier.

### Éprouver le pont

```bash
node tests-zeta/test-pont-zeta.js                                   # sans le cœur : rien ne se lance
TRIADE_RS=triade-rs/target/release/triade-rs \
TRIADE_RS_SUMS=triade-rs/target/release/SHA256SUMS \
node tests-zeta/test-pont-zeta.js                                   # le vrai binaire, épinglé ; aucune clé créée
```

L'épreuve du **vrai journal** (`init` fonde un domicile jetable, trois entrées s'écrivent,
`verify` les tient, un journal altéré est refusé) exige l'option `TRIADE_RS_JETABLE=1` :
créer une clé, même jetable, est un geste du maître (G014). **Elle n'est pas jouée par la
chaîne d'intégration, et elle n'a pas été jouée ici** — ni avec ce binaire, ni avec le cœur
Python public (la même option commande l'épreuve interne de Zeta). Ce qui est éprouvé, dès
aujourd'hui : le pont avec un faux moteur épinglé (la ligne de commande, l'ordre, les
reçus marqués factices), le refus d'un binaire en écart d'empreinte, et le `verify` du vrai
binaire en lecture seule sur les fixtures publics (ci-dessus).

### Le premier déroulé de la chaîne (2027-01-03, `main` 39efadf, run 53335752847)

- **`ubuntu-latest` : vert** — construction, épreuves du crate, conformité (`ok: true`, 42 gelés
  tenus sur 77), test du pont avec le binaire construit, `SHA256SUMS` en artefact. L'empreinte du
  binaire de la machine de GitHub diffère de la nôtre (`e97bf41b…` contre `0c1a8178…`) : deux
  machines, deux octets — attendu, et pourquoi l'identité d'octets ne se revendique qu'entre
  constructions d'une même machine.
- **`windows-latest` : rouge, à la construction** — et la cause n'est pas la chaîne : le cœur
  `triade-rs` 0.3.0 emploie, dans cinq fichiers (`write.rs`, `proposals.rs`, `sessions.rs`,
  `backup.rs`, `journal.rs`), des interfaces propres à Unix (modes de permission, descripteurs
  bruts — 33 lignes), pour l'essentiel dans la voie d'écriture gouvernée. **Aucun `triade-rs.exe`
  ne peut naître sans un portage du cœur**, qui est un chantier à part ; la tâche Windows restera
  rouge, dite telle, jusqu'alors.

### Ce que fait la chaîne d'intégration

Sur chaque demande de fusion qui touche ces dossiers, et sur chaque étiquette
`triade-rs-v*` : construction sur `windows-latest` et `ubuntu-latest` (chaîne épinglée,
verrou imposé), épreuves du crate, conformité gelée, test du pont avec le binaire construit,
`SHA256SUMS` à noms nus (la ligne que le pont épingle). Sur une étiquette, les binaires et la
somme vont en parution. Les actions sont épinglées par empreinte de commit. **Aucune clé
n'y est créée.** Si le dépôt n'autorise pas l'écriture de sa parution au jeton de la chaîne,
les pièces restent téléchargeables depuis le déroulé de la chaîne, et l'étape de parution
se dit en échec — rien n'est habillé.

---

## English

### What this is about

Anyone should be able, **without asking anyone for anything**, to redo what we did: build
the `triade-rs` core from the public sources, check a downloaded binary against the published
sum, run the same tests we run — and get the same verdicts. The pieces in this folder
(`pont-zeta/`, `tests-zeta/`) and the integration chain
(`.github/workflows/triade-rs.yml`, at the repository root) exist for that. The bridge files
are **the same bytes** as the Zeta application's: `pont-zeta/SHA256SUMS` is the proof — check
it with `sha256sum -c SHA256SUMS`.

### Inputs, pinned

| Input | Pin |
|---|---|
| Sources | this repository, commit `224aa2e441efea84fc201cc313a4a9544514f9e8`, folder `ZetaOS-triade-public-v1.12/triade-rs` (`triade-rs` 0.3.0, Apache-2.0) |
| Dependencies | `triade-rs/Cargo.lock`, enforced by `--locked` (a stale lock fails the build: intended) |
| Toolchain | **`rustc 1.101.0`** (4fe83d837, 2026-12-22) and `cargo 1.101.0` — the `CHAINE_RUST` value of the chain. The crate declares 1.75 as its minimum; the pinned toolchain is a single one |
| Flags | `CARGO_INCREMENTAL=0`, `RUSTFLAGS="--remap-path-prefix=<folder>=."` (no machine path in the binary); the crate's `release` profile: LTO, `codegen-units = 1`, `panic = "abort"`, `strip` |

### Build

```bash
cd ZetaOS-triade-public-v1.12/triade-rs
export CARGO_INCREMENTAL=0 RUSTFLAGS="--remap-path-prefix=$PWD=."
cargo build --release --locked        # → target/release/triade-rs (triade-rs.exe on Windows)
cargo test --locked                   # the crate's tests
./target/release/triade-rs conformity --vectors ../conformity/vectors
```

### What we measured here (Linux x86_64, a two-CPU sandbox, 2027-01-03)

| Step | Result |
|---|---|
| `cargo build --release --locked` | 130 s; binary of 5 785 152 bytes; sha256 `0c1a8178d9e139f4229c1a7a789e0f41736047069cef07a50a1979e15af9b50d` |
| `cargo test --locked` | all tests green, 0 failed |
| `conformity --vectors ../conformity/vectors` | `{"adversarial":24,"failures":[],"frozen":42,"held":77,"identity":11,"ok":true,"total":77}` |
| `verify` on the public fixture `linked-genesis` (read-only) | "journal intact", no error |
| `verify` on the public fixture `linked-journal-altered` (read-only) | "journal altered", six gaps named |
| `node tests-zeta/test-pont-zeta.js` (fake engine alone) | `TEST_PONT_OK` |
| the same with `TRIADE_RS` and `TRIADE_RS_SUMS` (the real binary) | `TEST_PONT_OK`: published pin "conforme", false pin "REFUSÉ (écart dit)" |

**What "reproducible" means here — no more, no less.**

- *Functional parity is required and checked*: at the same commit and toolchain,
  `cargo test`, conformity and the bridge test return the same verdicts. That is what
  "external tests under the same conditions as internal tests" means.
- *Byte identity is observed, never presumed.* Linux: two builds from a cleaned target, same toolchain, on this machine, returned **the same
  bytes** (sha256 `0c1a8178…9b50d`, in 130 s then 83 s). Observed here, between those two
  builds — not extended to other machines, which nobody here has tried..
  Windows: no binary was built in this sandbox (no Windows toolchain here); it comes from
  the integration chain, and its byte identity across machines is **not claimed** (Windows
  executables carry the linker's timestamp) — its published sum is the sum of the very piece
  you download.
- A sum different from ours is therefore not, by itself, a fault: on another machine or
  toolchain a different binary is expected. What is not negotiable: the test verdicts, and
  the conformity of the **published** sum to the **downloaded** piece.

### Getting the binary — the path that counts

The binary Zeta serves must come from a **`triade-rs-v*` release** of this repository (built
by the integration chain, which attaches `triade-rs`, `triade-rs.exe` and `SHA256SUMS`), or
be built from these sources. Never from an attachment, never from a copy on a workstation.

```bash
sha256sum -c SHA256SUMS --ignore-missing        # Linux: YOUR platform's line must read "OK"
```

On Windows, `Get-FileHash -Algorithm SHA256 triade-rs.exe` returns the same hash as the
`triade-rs.exe` line of the file.

### Testing the bridge

```bash
node tests-zeta/test-pont-zeta.js                                   # without the core: nothing is launched
TRIADE_RS=triade-rs/target/release/triade-rs \
TRIADE_RS_SUMS=triade-rs/target/release/SHA256SUMS \
node tests-zeta/test-pont-zeta.js                                   # the real binary, pinned; no key created
```

The **real journal** trial (`init` founds a throwaway home, three entries are written,
`verify` holds them, an altered journal is refused) requires the option `TRIADE_RS_JETABLE=1`:
creating a key, even a throwaway one, is the master's gesture (G014). **It is not run by
the integration chain, and it was not run here** — neither with this binary nor with the
public Python core (the same option gates Zeta's internal trial). What is tested, as of
today: the bridge with a pinned fake engine (the command line, the order, the receipts
marked as fake), the refusal of a binary whose hash differs from its pin, and the real
binary's `verify` read-only on the public fixtures (above).

### The chain's first run (2027-01-03, `main` 39efadf, run 53335752847)

- **`ubuntu-latest`: green** — build, the crate's tests, conformity (`ok: true`, 42 frozen held
  out of 77), the bridge test with the built binary, `SHA256SUMS` as an artifact. The binary's
  hash on GitHub's machine differs from ours (`e97bf41b…` against `0c1a8178…`): two machines,
  two binaries — expected, and why byte identity is claimed only between builds of one machine.
- **`windows-latest`: red, at the build step** — and the cause is not the chain: the
  `triade-rs` 0.3.0 core uses, in five files (`write.rs`, `proposals.rs`, `sessions.rs`,
  `backup.rs`, `journal.rs`), Unix-only interfaces (permission modes, raw descriptors — 33
  lines), mostly in the governed write path. **No `triade-rs.exe` can exist without porting the
  core**, which is a work item of its own; the Windows job stays red, said as such, until then.

### What the integration chain does

On every pull request touching these folders, and on every `triade-rs-v*` tag: build on
`windows-latest` and `ubuntu-latest` (pinned toolchain, lock enforced), the crate's tests,
frozen conformity, the bridge test with the built binary, and a bare-named `SHA256SUMS`
(the line the bridge pins). On a tag, binaries and sum go to a release. Actions are pinned
by commit hash. **No key is created there.** If the repository does not grant release
writing to the chain's token, the pieces remain downloadable from the run and the release
step reports a failure — nothing is dressed up.
