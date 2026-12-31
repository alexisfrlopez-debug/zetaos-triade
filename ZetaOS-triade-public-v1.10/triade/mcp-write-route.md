# Modèle de menace — la voie d'écriture du serveur MCP (ouverte, gouvernée — seconde tranche)
# Threat model — the MCP server's write route (open, governed — second tranche)

**Statut · Status (lié au manifeste d'état des capacités, `docs/manifeste-capacites.json` — jamais écrit à la main) :**

<!-- @etat mcp.voie_ecriture fr -->Depuis le 31 décembre 2026, **la voie d'écriture gouvernée est ouverte en deuxième tranche** — fermée par défaut, ouverte seulement d'un dossier de file donné au lancement (`--proposals DOSSIER`) : un agent inscrit au registre **propose** une entrée signée de sa clé de proposition — schéma canonique versionné, aléa et numéro de séquence, quotas à l'heure et **quota par session**, trace de chaque appel — dans une file HORS du journal, **scellée à la clef du coffre** ; un **signataire distinct** du porteur, quand il est inscrit, contresigne de SA clé avant toute acceptation ; le porteur seul **juge** (`triade proposals accept|reject|collect|purge`), et ses **manifestes de témoins** livrent l'équivocation à un tiers. Sans ce drapeau, l'outil `entry_propose` n'est ni listé ni servi. Le modèle en est le modèle de menace v1.6 (section 7), les contrôles détaillés `triade/mcp-write-route.md`.<!-- /@etat -->

<!-- @etat mcp.voie_ecriture en -->Since December 31, 2026, **the governed write route is open as a second tranche** — closed by default, opened only by a queue directory given at launch (`--proposals DIR`): an agent registered at the registry **proposes** an entry signed with its proposal key — a versioned canonical schema, nonce and sequence number, hourly quotas and a **session quota**, a trace of every call — into a queue OUTSIDE the journal, **sealed at the vault's key**; a **signer distinct** from the holder, once registered, countersigns with ITS key before any acceptance; the holder alone **judges** (`triade proposals accept|reject|collect|purge`), and its **witnesses' manifests** hand equivocation to a third party. Without that flag, the `entry_propose` tool is neither listed nor served. Its model is threat model v1.6 (section 7), its detailed controls `triade/mcp-write-route.md`.<!-- /@etat -->

La présente pièce est le **modèle détaillé** de la voie : elle est compilée au modèle de menace v1.6 (section 7, qui intègre son adversaire, sa file scellée, ses clés, son signataire distinct, sa contresignature, sa purge et ses témoins) et en cinquième partie de la compilation ; en cas de divergence, le modèle de menace prévaut. Version 1.2 de la pièce (31 décembre 2026, treizième session, suite) : la file scellée et son quota par session (section 8), le cycle de vie des clés de proposition et le signataire distinct (section 9), la contresignature à deux (section 10), la purge (section 11), les témoins d'équivocation (section 12).

This piece is the route's **detailed model**: it is compiled into threat model v1.6 (section 7, which integrates its adversary, its sealed queue, its keys, its distinct signer, its countersignature, its purge and its witnesses) and as part five of the compilation; should they diverge, the threat model prevails. Version 1.2 of the piece (December 31, 2026, thirteenth session, continued): the sealed queue and its session quota (section 8), the proposal keys' life cycle and the distinct signer (section 9), the countersignature by two (section 10), the purge (section 11), the equivocation witnesses (section 12).

## 1. Ce que la voie porte — et ce qu'elle ne porte pas · What the route carries — and what it does not

La voie porte **une proposition d'entrée** : un type, un flux, une charge utile — signés de la clé de proposition de l'agent,
selon le schéma canonique versionné `triade/proposal/v1` (`triade/proposal-schema-v1.json`). Elle ne porte ni scellement, ni
création, reprise ou destruction de session, ni ancrage : ces gestes portent une signature — la graine d'identité signe les
manifestes, une clé de session chiffre ses tours — et demeurent hors du serveur, à la ligne de commande `triade`, au porteur du
domicile.

The route carries **one proposed entry**: a type, a stream, a payload — signed with the agent's proposal key, per the versioned
canonical schema `triade/proposal/v1` (`triade/proposal-schema-v1.json`). It carries neither sealing, nor creating, resuming or
destroying a session, nor anchoring: those gestures bear a signature — the identity seed signs the manifests, a session key
encrypts its turns — and stay outside the server, at the `triade` command line, with the home's holder.

## 2. Les biens protégés · The protected assets

- **La graine d'identité** : qui la tient signe au nom du domicile. Elle ne quitte jamais le magasin de clés ; le serveur ne
  l'ouvre jamais, la voie ouverte ou fermée.
- **L'enveloppe et les clés de session** : qui les tient lit le clair des tours.
- **L'intégrité du journal** : la chaîne, les scellés, la chaîne des manifestes — rien n'y entre qu'au geste du porteur.
- **La disponibilité du domicile** : un journal submergé d'entrées ne se relit plus ; une file submergée ne se juge plus.
- **Le registre des agents** : qui y écrit dit qui peut proposer. Le porteur seul y écrit.

- **The identity seed**: whoever holds it signs in the home's name. It never leaves the key store; the server never opens it,
  the route open or closed.
- **The envelope and the session keys**: whoever holds them reads the turns in the clear.
- **The journal's integrity**: the chain, the seals, the manifest chain — nothing enters but by the holder's gesture.
- **The home's availability**: a journal flooded with entries can no longer be read; a queue flooded with proposals can no longer be judged.
- **The agents registry**: whoever writes it says who may propose. The holder alone writes there.

## 3. Les abus modélisés · The modelled abuses

| # | Abus · Abuse | Effet recherché · Sought effect |
|---|---|---|
| A1 | **Entrée forgée** · Forged entry | Faire tenir au journal un acte qui n'eut pas lieu · Have the journal hold an act that did not occur |
| A2 | **Rejeu** · Replay | Redéposer un appel légitime capté, pour le doubler · Re-lay a captured legitimate call, to double it |
| A3 | **Inondation** · Flood | Submerger le journal ou le disque d'entrées vides · Flood the journal or the disk with empty entries |
| A4 | **Enveloppe fausse** · Wrong envelope | Faire signer un manifeste d'autres entrées que celles lues · Have a manifest sign other entries than those read |
| A5 | **Destruction** · Destruction | Détruire une clé de session pour effacer une trace, ou effacer un certificat d'effacement · Destroy a session key to erase a trace, or erase an erasure certificate |
| A6 | **Agent injecté** · Prompt-injected agent | Détourner un agent légitime par un texte hostile lu dans une entrée · Divert a legitimate agent through hostile text read in an entry |

## 4. Les contrôles — implémentés et éprouvés · The controls — implemented and proven

- **Clés par agent** · Per-agent keys : un agent ne reçoit jamais la graine. Il tient une clé de proposition, propre à son
  identifiant, révocable seule (`triade proposals revoke`) ; l'inscription et la révocation entrent au journal comme des actes
  (`agent.registered`, `agent.revoked`). La signature des manifestes demeure au porteur.
- **Séparation des pouvoirs** · Separation of powers : un agent **propose**, il ne **signe** pas. La proposition entre dans une
  file (`proposals/pending/`) ; le porteur la relit (`triade proposals list`), la contresigne (`accept` — l'entrée entre au
  journal par la voie ordinaire `append`, puis l'acte `proposal.countersigned` la lie à son auteur) ou la refuse (`reject
  --reason` — acte `proposal.rejected`). Aucun processus ne tient à la fois la proposition et la signature : le serveur ne
  tient aucune clé et n'écrit jamais au journal.
- **Validation de schéma** · Schema validation : chaque proposition est validée contre le schéma versionné et canonique avant
  d'entrer dans la file — huit champs exactement, la forme signée en JSON canonique (RFC 8785), un flottant ou un entier hors
  I-JSON refusé ; une proposition malformée est refusée (`bad_schema`, `not_canonical`), nommée, jamais réparée. Le porteur
  revalide et revérifie la signature à la contresignature : un fichier altéré ne se contresigne pas.
- **Quotas** · Quotas : par agent et par heure — nombre d'entrées et octets (défaut : 60 entrées, 1 Mio), taille d'une charge
  utile (défaut : 64 Kio ; au plus 4 Mio, la borne du format) ; la file tient au plus 1 000 éléments en file ou 64 Mio. Un quota
  dépassé se refuse (`quota`, `payload_too_large`, `queue_full`), se nomme, se consigne. La fenêtre glisse sur une heure.
- **Journalisation des appels** · Logging of calls : chaque appel — accepté, refusé, quota dépassé — entre à l'instant même,
  fsync, dans le journal des appels (`proposals/refusals.jsonl`), avec l'identifiant de l'agent et le motif ; le refus est une
  trace, pas un silence. Le journal des appels vit HORS du journal signé : deux générations d'un Mio au plus, et deux
  générations pleines ferment la file (`log_full`) — nulle acceptation sans trace — jusqu'au geste du porteur (`triade
  proposals collect`), qui les recueille au journal signé en actes `proposals.calls`, puis le vide.
- **Rejeu** · Replay : chaque proposition porte un aléa (seize octets) et un numéro de séquence par agent ; un numéro déjà
  atteint ou un aléa vu se refuse (`replay`). L'état se tient sous verrou (`state.json`) et se resserre sur les fichiers mêmes de
  la file : un état perdu ou coupé ne rouvre rien — la file se souvient ; un état illisible se dit (`state_unreadable`) et renaît
  par le recueil.
- **Aucune clé dans le bac de l'agent** · No key in the agent's sandbox : la graine et l'enveloppe restent invisibles du bac,
  comme pour la lecture. L'agent signe dans son bac (`triade propose keygen|sign`, clé en 0600), hors du domicile. La garde du
  serveur ne desserre qu'aux chemins nommés du dossier des propositions — et seulement quand le porteur a ouvert la voie au
  lancement : le registre, le journal, les clés, tout autre fichier restent refusés et nommés.

- **Per-agent keys**: an agent never receives the seed. It holds a proposal key, specific to its identifier, revocable alone
  (`triade proposals revoke`); registering and revoking enter the journal as acts (`agent.registered`, `agent.revoked`). The
  signing of manifests remains the holder's.
- **Separation of powers**: an agent **proposes**, it does not **sign**. The proposal enters a queue (`proposals/pending/`); the
  holder re-reads it (`triade proposals list`), countersigns (`accept` — the entry enters the journal by the ordinary `append`
  route, then the act `proposal.countersigned` binds it to its author) or refuses it (`reject --reason` — act
  `proposal.rejected`). No process holds both the proposal and the signature: the server holds no key and never writes the journal.
- **Schema validation**: each proposal is validated against the versioned, canonical schema before entering the queue — eight fields
  exactly, the signed form in canonical JSON (RFC 8785), a float or an integer outside I-JSON refused; a malformed proposal is
  refused (`bad_schema`, `not_canonical`), named, never repaired. The holder re-validates and re-verifies the signature when
  countersigning: an altered file is not countersigned.
- **Quotas**: per agent and per hour — number of entries and bytes (default: 60 entries, 1 MiB), payload size (default: 64 KiB;
  at most 4 MiB, the format's bound); the queue holds at most 1,000 queued items or 64 MiB. An exceeded quota is refused
  (`quota`, `payload_too_large`, `queue_full`), named, recorded. The window closes at the hour.
- **Logging of calls**: every call — accepted, refused, quota exceeded — is traced at once, fsync'd, in the call log
  (`proposals/refusals.jsonl`), with the agent's identifier and the reason; a refusal is a trace, never a silence. The call log
  lives OUTSIDE the signed journal: two generations of at most 1 MiB each, and two full generations close the queue
  (`log_full`) — no acceptance without a trace — until the holder's gesture (`triade proposals collect`), which gathers them
  into the signed journal as `proposals.calls` acts, then empties them.
- **Replay**: each proposal carries a nonce (sixteen bytes) and a per-agent sequence number; a number already reached or a seen
  nonce is refused (`replay`). The state is held under a lock (`state.json`) and tightens on the queue's own files: a lost or cut
  state opens nothing — the queue remembers; an unreadable state is told (`state_unreadable`) and reborn by the gathering.
- **No key in the agent's sandbox**: the seed and the envelope stay invisible from the sandbox, as for reading. The agent signs in
  its sandbox (`triade propose keygen|sign`, key at 0600), outside the home. The server's guard loosens only at the named paths
  of the proposals directory — and only when the holder opened the route at launch: the registry, the journal, the keys, every
  other file stay refused and named.

## 5. Les contrôles contre chaque abus, et leur résidu · The controls against each abuse, and its residue

| # | Contrôles · Controls | Résidu · Residue |
|---|---|---|
| A1 | Séparation des pouvoirs ; validation de schéma ; signature à la clé inscrite · Separation of powers; schema validation; the signature against the registered key | Un porteur distrait peut contresigner une proposition fausse ; l'attribution vaut ce que vaut la garde de la clé de proposition, dans le bac de l'agent · A careless holder may countersign a false proposal; attribution is worth the custody of the proposal key, in the agent's sandbox |
| A2 | Aléa, numéro de séquence, état sous verrou resserré sur la file · Nonce, sequence number, a state under lock tightened on the queue | Un rejeu entre deux domiciles distincts n'est pas vu ici ; une coupure entre l'écriture du fichier et celle de l'état laisse la proposition en file sous un refus dit à l'appelant — le porteur la voit, un nouvel essai peut la doubler · A replay across two distinct homes is not seen here; a cut between the file's write and the state's leaves the proposal queued under a refusal told to the caller — the holder sees it, a new attempt may double it |
| A3 | Quotas ; borne de la file ; journal des appels borné, fermé à deux générations · Quotas; the queue's bound; a bounded call log, closed at two generations | La trace d'un refus reste non signée jusqu'au recueil du porteur ; le disque tient au plus 1 000 éléments en file · A refusal's trace stays unsigned until the holder gathers it; the disk holds at most 1,000 queued items |
| A4 | Le manifeste signé est calculé par le signataire, jamais par l'agent · The signed manifest is computed by the signer, never by the agent | Un signataire compromis ment — l'ancre externe seule le dit · A compromised signer lies — only the external anchor says so |
| A5 | La destruction exige le geste du porteur ; son certificat entre au journal et ne s'efface pas ; le registre des agents se révoque au journal · Destruction requires the holder's gesture; its certificate enters the journal and is not erased; the agents registry revokes at the journal | Un registre réécrit hors du journal ne se voit qu'aux actes qui manquent · A registry rewritten outside the journal is seen only by the acts that miss |
| A6 | Le texte d'une entrée n'est jamais une capacité : aucun outil n'est accordé sur sa parole · An entry's text is never a capability: no tool is granted on its word | L'agent injecté peut encore **proposer** ; la séparation des pouvoirs borne l'effet à un geste du porteur — un refus consigné, un refus motivé au journal · The injected agent may still **propose**; the separation of powers bounds the effect to a holder's gesture — a recorded refusal, a motivated refusal in the journal |

## 6. La décision · The decision

**Ce qui est ouvert** : la proposition d'entrée, sous les contrôles de la section 4, dans les deux implantations (le serveur Python
et le serveur Rust — même outil, mêmes refus au byte près, une seule file lue par les deux lignes de commande). **Ce qui reste
fermé** : sceller, créer, reprendre ou détruire une session, ancrer — et tout appel à la voie sur un serveur lancé sans dossier.

**Ce que la seconde tranche livre** (31 décembre 2026, treizième session, suite) : un signataire distinct du porteur sur la même machine, hors du bac de l'agent (section 9) ; des quotas par session, pas seulement par agent (section 8) ; des témoins d'équivocation (section 12) ; la file scellée à la clef du coffre et la purge du jugé (sections 8 et 11) ; et la présente révision datée de la pièce.
session, pas seulement par agent ; des témoins d'équivocation ; et une révision datée de la présente pièce.

**What is open**: the entry proposal, under section 4's controls, in both implementations (the Python server and the Rust
server — the same tool, the same refusals to the byte, one queue read by both command lines). **What stays closed**: sealing,
creating, resuming or destroying a session, anchoring — and any call to the route on a server launched without a directory.

**What the second tranche delivers** (December 31, 2026, thirteenth session, continued): a signer distinct from the holder, on the same machine, outside the agent's sandbox (section 9); quotas per session, not only per agent (section 8); equivocation witnesses (section 12); the queue sealed at the vault's key and the purge of the judged (sections 8 and 11); and this dated revision of the piece.
quotas per session, not only per agent; equivocation witnesses; and a dated revision of this piece.

## 7. Les épreuves · The trials

Les épreuves de `triade/tests/test_mcp_write.py` posent chaque refus par son nom et sa trace : la voie fermée par défaut et
l'outil ni listé ni servi ; le dossier non fondé ou non 0700 refusé au lancement ; la proposition signée qui entre dans la file et
jamais au journal ; le schéma épinglé et jamais réparé ; A1 à A6 chacun ; l'état coupé dit et rendu à la vie par le recueil ; la ligne de
commande sur un vrai tuyau ; et, entre les deux serveurs, la parité — la file écrite par l'un jugée par la ligne de commande de
l'autre.

The trials of `triade/tests/test_mcp_write.py` lay every refusal by its name and its trace: the route closed by default and the
tool neither listed nor served; an unfounded or non-0700 directory refused at launch; the signed proposal entering the queue
and never the journal; the schema pinned and never repaired; each of A1 to A6; the cut state told and reborn by the gathering;
the command line over a real pipe; and, between the two servers, parity — the queue written by one judged by the other's
command line.

**Les épreuves du harnais Rust (31 décembre 2026, douzième session).** `triade-rs/tests/proposals.rs` : trente-sept épreuves Rust de la voie d'écriture, miroir
des vingt de la référence, écrites pour que la passe de mutation de `proposals.rs` et de `mcp.rs` lise un verdict et non un silence — la voie
fermée et l'outil ni listé ni servi ; le dossier non fondé ou non 0700 refusé au lancement ; la proposition signée qui entre dans la file
au byte près (0600) et jamais au journal ; le schéma épinglé, jamais réparé, huit champs dont un mauvais, la borne I-JSON comprise ; A1 ; A2
(l'aléa et le numéro, l'état perdu ou illisible, la mémoire des aléas bornée) ; A3 (les quotas à l'heure exacte, la borne de la file en nombre
et en octets, à l'unité près) ; A4 (la contresignature, le refus motivé, le recueil borné, l'idempotence par le journal) ; le journal des
appels qui tourne puis ferme la file ; l'état coupé dit et rené, l'état mal formé lu sans panique ; le verrou attendu puis pris ; l'agent qui
signe, le compteur de séquence ; le registre et ses refus ; la liste du porteur ; la ligne de commande du porteur ; le serveur sur les deux ères,
son horloge. `triade-rs/tests/mcp.rs` éprouve la frontière du serveur hors de la voie : les codes de faute du protocole, la frontière de lecture
stricte, le binaire sur un vrai tuyau, les arguments des outils de lecture refusés par leur nom, le jeton réel de l'autorité de temps servi par le serveur.
**En les écrivant, quatre écarts de l'implantation Rust avec la référence furent nommés et fermés** : le signataire Rust acceptait un entier
hors I-JSON dans une charge née en mémoire (la référence le refuse `not_canonical`) ; les instructions du serveur lancé sans dossier
disaient « READ-ONLY and holds no key » là où la référence dit « READ-ONLY over the journal and holds no key » (trois écarts de texte, dans
les deux langues) ; la liste du porteur doublait la clé `id` d'une proposition valide ; la relecture d'une proposition au mauvais schéma
rendait un identifiant que la référence omet. **La passe de mutation ciblée, le même jour** : 488 mutants sur `proposals.rs` et 260 sur `mcp.rs`,
tous testés — 476 attrapés, 12 survivants lus mutant par mutant (sept équivalents démontrés, trois de vivacité, une frontière d'horloge, une
durabilité) ; `json.rs`, qui a gagné `within_ijson`, repassé en entier (164 mutants, aucun survivant) ; le relevé tient huit modules, 1 192 mutants
testés, 97,9 % (`docs/mutation-triade-rs.json`).

**Le miroir Rust de la seconde tranche (31 décembre 2026, treizième session, suite).** `triade-rs/tests/proposals.rs` passe de vingt-quatre à
trente-sept épreuves Rust de la voie d'écriture : les vingt-quatre adaptées à la clef de la file, treize nouvelles — la clef fondée par `register`
(0600, 32 octets), absente ou trop ouverte, refusée nommément ; le descripteur hérité (`exec 3<clef ; exec triade-rs serve-mcp …`, de bout en
bout) ; le scellement et le fichier altéré refusé `ciphertext_bad` ; le quota par session et le refus `quota_session` ; le bilan du lancement écrit
au journal des appels à la fermeture ; une file fondée en clair, scellée au `register` (acte `queue.encrypted`) ; la purge avec âge et acte ancien ; le
signataire distinct (inscription, contresignature, acceptation portant `signer` et `csig`, révocation) ; deux manifestes de témoins et
l'équivocation nommée ; les gestes de la ligne de commande ; la frontière de la file ; l'analyseur ISO 8601 et l'ordre du manifeste des témoins ; les fichiers déplacés par une main. La parité (`tests.test_mcp_write.TestRustParityWriteRoute`)
est repassée : la file écrite par un serveur se juge par l'autre ligne de commande, les fichiers scellés écrits par l'un s'ouvrent à l'autre. **Les
écarts résiduels entre les deux implantations, dits** : les messages des erreurs d'entrée-sortie (Python recopie `str(OSError)`, Rust dit
« chemin : raison », et les messages anciens gardent « (os error N) ») — mêmes codes de refus ; le texte des erreurs d'analyse JSON (celui de
l'analyseur de chaque exécution) — mêmes codes ; `--older-than` lit les formes étendues ISO 8601 des actes, la forme basique (`YYYYMMDD…`),
acceptée par Python ≥ 3.11, y est lue « illisible → récente » — gardée, jamais purgée ; `check-witnesses` sur un fichier illisible dit le chemin
autrement ; la valeur de `TRIADE_QUEUE_KEY_FD` accepte les soulignés à la référence (`int`) et non en Rust ; la frontière d'écriture, en Rust, est
une politique que la file consulte à chacune de ses opérations de fichier, non une garde interceptant les appels système comme à la référence.

**La passe de mutation ciblée sur les lignes de la seconde tranche (31 décembre 2026, treizième session, suite).** Les 615 mutants des lignes touchées par la seconde
tranche (`--in-diff`, cargo-mutants 27.1.0), tous testés — 327 attrapés, 78 survivants, 208 inviables, 2 en délai ; quatre ajouts au harnais Rust, écrits en les lisant (l'analyseur ISO 8601
date par date, siècles bissextiles compris ; l'ordre du manifeste des témoins ; les fichiers déplacés par une main — contresignature sous un autre nom, manifeste à neuf clefs,
fichier scellé sous un autre nom, fichier clair mal formé — ; les formes de `truthy` et la frontière de son propre dossier) et quatre repassages des fonctions éprouvées :
**22 survivants restent, lus mutant par mutant** — treize équivalents démontrés (les trois de `same_keys` et les trois de `read_countersign` : l'identifiant recomputé ou la
signature refusent du même refus ; les deux de `days_from_civil` : la branche des années négatives est inatteignable, l'analyseur refusant toute année inférieure à 1 ;
`Allowance::rel` : un chemin égal au dossier y commence ; `Queue::fold` : un nom étranger est refusé par la lecture scellée qui suit ; les deux de `check_witnesses` : la
longueur et la signature lient les noms des clefs ; `load_queue_key_from` : lire jusqu'à la fin compte les mêmes 32 octets) ; cinq de vivacité (`found_queue_key` ×3 : deux
fondations à la fois, une course qu'aucune épreuve déterministe ne tient ; `collect` : seuls les refus du verrou atteignent la garde ; `load_queue_key_from` : une lecture
interrompue) ; une frontière de morceau (`purge` : un morceau d'exactement `COLLECT_CHUNK` entrées) ; deux inatteignables (`list_pending` : l'identifiant de repli d'une
entrée sans `id`, refusée avant) ; une valeur morte (`run_command` : le compte des équivocations, le code de sortie lisant `equivocal`). Le relevé tient huit modules,
1 807 mutants testés, 96,9 % (`docs/mutation-triade-rs.json`) ; les lignes intactes de `proposals.rs` et `mcp.rs` gardent leur sort du relevé de la v0.37.1 — une borne
inférieure honnête : un jeu d'épreuves plus large ne peut tuer davantage.

**The Rust harness's trials (December 31, 2026, twelfth session).** `triade-rs/tests/proposals.rs`: trente-sept Rust trials of the write route, a mirror of the
twenty of the reference, written so that the mutation pass over `proposals.rs` and `mcp.rs` reads a verdict and not a silence — the route
closed by default and the tool neither listed nor served; an unfounded or non-0700 directory refused at launch; the signed proposal
entering the queue to the byte (0600) and never the journal; the schema pinned, never repaired, eight fields with one wrong, the I-JSON bound
included; A1; A2 (nonce and number, the lost or unreadable state, the nonce memory bounded); A3 (quotas at the exact hour, the queue's bound in
count and in bytes, to the unit); A4 (the countersignature, the motivated refusal, the bounded gathering, idempotence through the journal); the
call log that rotates then closes the queue; the cut state told and reborn, the malformed state read without a panic; the lock waited for then
taken; the agent signing, the sequence counter; the registry and its refusals; the holder's list; the holder's command line; the server over both
eras, its clock. `triade-rs/tests/mcp.rs` tries the server's boundary outside the route: the protocol's fault codes, the strict reading
boundary, the binary over a real pipe, the reading tools' arguments refused by name, the time authority's real token served by the server.
**Writing them named and closed four gaps of the Rust implementation against the reference**: the Rust
signer accepted an integer outside I-JSON in a payload born in memory (the reference refuses it `not_canonical`); the instructions of a
server launched without a directory said "READ-ONLY and holds no key" where the reference says "READ-ONLY over the journal and holds no
key" (three textual gaps, in both languages); the holder's list doubled the `id` key of a valid proposal; the re-reading of a proposal
with a wrong schema returned an identifier the reference omits. **The targeted mutation pass, the same day**: 488 mutants over `proposals.rs`
and 260 over `mcp.rs`, every one tested — 476 caught, 12 survivors read mutant by mutant (seven shown equivalents, three of liveness, one clock
boundary, one of durability); `json.rs`, which gained `within_ijson`, re-run whole (164 mutants, no survivor); the record holds eight modules,
1,192 mutants tested, 97.9 % (`docs/mutation-triade-rs.json`).

**The Rust mirror of the second tranche (December 31, 2026, thirteenth session, continued).** `triade-rs/tests/proposals.rs` moves from twenty-four
to thirty-seven Rust trials of the write route: the twenty-four adapted to the queue key, thirteen new — the key founded by `register`
(0600, 32 bytes), absent or too open, refused by name; the inherited descriptor (`exec 3<key ; exec triade-rs serve-mcp …`, end to
end); the sealing and an altered file refused `ciphertext_bad`; the session quota and the refusal `quota_session`; the launch's balance written
to the call log at closing; a queue founded in the clear, sealed at `register` (act `queue.encrypted`); the purge with an age and an old act; the
distinct signer (registration, countersignature, acceptance bearing `signer` and `csig`, revocation); two witness manifests and
equivocation named; the command line's gestures; the queue's boundary; the ISO 8601 parser and the witness manifest's order; the files a hand misplaces. The parity (`tests.test_mcp_write.TestRustParityWriteRoute`)
is run again: the queue written by one server is judged by the other command line, the sealed files written by one open at the other. **The
residual gaps between the two implementations, stated**: the messages of input-output errors (Python copies `str(OSError)`, Rust says
"path: reason", and the older messages keep "(os error N)") — the same refusal codes; the text of JSON parsing errors (that of each runtime's
parser) — the same codes; `--older-than` reads the acts' extended ISO 8601 forms, the basic form (`YYYYMMDD…`), accepted by Python ≥ 3.11, is
read "unreadable → recent" there — kept, never purged; `check-witnesses` on an unreadable file tells the path otherwise; the value of
`TRIADE_QUEUE_KEY_FD` accepts underscores at the reference (`int`) and not in Rust; the write boundary, in Rust, is a policy the queue consults
at each of its file operations, not a guard intercepting system calls as at the reference.

**The targeted mutation pass over the second tranche's lines (December 31, 2026, thirteenth session, continued).** The 615 mutants of the lines the second tranche touched
(`--in-diff`, cargo-mutants 27.1.0), every one tested — 327 caught, 78 survivors, 208 unviable, 2 timed out; four additions to the Rust harness, written while reading them (the ISO 8601 parser date
by date, leap centuries included; the witness manifest's order; the files a hand misplaces — a countersignature under another name, a manifest with nine keys, a sealed file
under another name, a malformed clear file —; the shapes of `truthy` and the boundary over its own folder) and four replays of the proven functions: **22 survivors remain,
read mutant by mutant** — thirteen shown equivalents (the three of `same_keys` and the three of `read_countersign`: the recomputed identifier or the signature refuses the same
refusal; the two of `days_from_civil`: the negative-year branch is unreachable, the parser refusing every year below 1; `Allowance::rel`: a path equal to the folder starts with
it; `Queue::fold`: a foreign name is refused by the sealed read that follows; the two of `check_witnesses`: the length and the signature bind the key names;
`load_queue_key_from`: reading to the end counts the same 32 bytes); five of liveness (`found_queue_key` ×3: two foundations at once, a race no deterministic trial holds;
`collect`: only the lock's refusals reach the guard; `load_queue_key_from`: an interrupted read); one chunk boundary (`purge`: a chunk of exactly `COLLECT_CHUNK` entries);
two unreachable (`list_pending`: the fallback identifier of an entry without `id`, refused before); one dead value (`run_command`: the equivocations' count, the exit code
reading `equivocal`). The record holds eight modules, 1,807 mutants tested, 96.9 % (`docs/mutation-triade-rs.json`); the untouched lines of `proposals.rs` and `mcp.rs` keep
their outcome from the v0.37.1 record — an honest lower bound: a wider trial set can only kill more.

## 8. La file des propositions — lieu, mode, scellement, clef, quota par session, lien d'écriture, bornes, sort · The proposals queue — place, mode, sealing, key, session quota, write bind, bounds, end

- **Lieu** : `DOMICILE/proposals` par défaut — au domicile, **hors du journal et hors du coffre `keys/`** — ou tout dossier choisi par le porteur au lancement (`--proposals DOSSIER`) ; sous le journal ou sous le coffre, le lanceur `zetaos-mcp` refuse nommément. Le serveur n'écrit qu'aux chemins nommés du dossier (`state.json`, `.lock`, `pending/<id>.json`, `refusals*.jsonl`) ; le registre `agents.json` est écrit par le porteur seul, jamais par le serveur. L'invariant du domicile se lit ainsi : `keys/` est le seul endroit mutable du domicile **hors la file**, quand le porteur a ouvert la voie.
- **Mode** : dossier 0700 (refusé sinon au lancement), fichiers 0600 en création exclusive, `pending/` et `done/` en 0700.
- **Scellée, et dite telle** : chaque fichier de la file porte l'en-tête `TRIADE-Q1`, un aléa de 12 octets et le JSON canonique de la proposition chiffré et scellé à la clef de la file (ChaCha20-Poly1305, l'en-tête pour donnée associée) ; rien ne s'y lit en clair sur le disque ; un fichier en clair, altéré ou d'une autre clef se refuse nommément (`ciphertext_bad`). Une file née en clair sous la première tranche se scelle sur place au geste `register` (acte `queue.encrypted`).
- **La clef de la file** : `DOMICILE/keys/queue.key` — 32 octets, 0600, fondée au coffre par `triade proposals register`, jamais par le serveur, jamais remplacée ; le lanceur `zetaos-mcp` l'ouvre en lecture avant le bac et la lègue au serveur par le descripteur hérité 3 (`TRIADE_QUEUE_KEY_FD`, `--preserve-fds 3` : aucun chemin du coffre n'est visible dans le bac) ; sans bubblewrap, le serveur la lit au coffre avant de poser sa garde ; absente ou mal posée, le lancement se refuse nommément (`no_queue_key`, `bad_queue_key`).
- **Le quota par session** : `--session-quota N` au lancement du serveur (200 par défaut, de 1 à 1 000) borne les acceptations d'un lancement ; au-delà, `quota_session` jusqu'au lancement suivant ; le bilan du lancement (`accepted`, `refused`, `quota`) entre au journal des appels à la fermeture de l'entrée standard.
- **Dans le bac** : sous bubblewrap (Couche 1.3.2 et suivantes), le dossier de la file est lié **en écriture, lui seul**, par-dessus le domicile lié en lecture seule ; `/usr`, `/etc` et le paquet du cœur en lecture seule, `/tmp` éphémère, réseau fermé. Sans bubblewrap, la garde du serveur seule tient : tout ouvert en écriture hors des chemins nommés de la file se refuse, nommé.
- **Les bornes** (constantes du code, `MAX_PENDING`, `MAX_PENDING_BYTES`, `REFUSALS_ROTATE_BYTES`) : au plus 1 000 éléments en file ou 64 Mio ; journal des appels de deux générations d'un Mio — deux générations pleines ferment la file (`log_full`) jusqu'au recueil.
- **Le sort** : `refusals.jsonl` est vidé au recueil (`collect`) et `refusals.1.jsonl` effacé ; `state.json` renaît du recueil s'il est illisible ; les propositions jugées demeurent en `done/` jusqu'à la **purge** du porteur (section 11), qui n'efface que le jugé au journal, après réécriture aléatoire. Un programme du même compte lit le coffre, donc la clef de la file : il peut lire les propositions et en effacer une avant jugement — le journal des appels garde la trace de l'appel qui la déposa, non son contenu — dit au modèle de menace v1.6, sections 5 et 7.

- **Place**: `HOME/proposals` by default — in the home, **outside the journal and outside the `keys/` vault** — or any directory chosen by the holder at launch (`--proposals DIR`); under the journal or under the vault, the `zetaos-mcp` launcher refuses by name. The server writes only at the directory's named paths (`state.json`, `.lock`, `pending/<id>.json`, `refusals*.jsonl`); the `agents.json` registry is written by the holder alone, never by the server. The home's invariant reads thus: `keys/` is the home's only mutable place **outside the queue**, when the holder has opened the route.
- **Mode**: directory 0700 (refused otherwise at launch), files 0600 by exclusive creation, `pending/` and `done/` at 0700.
- **Sealed, and said so**: every queue file bears the header `TRIADE-Q1`, a 12-byte nonce and the proposal's canonical JSON encrypted and sealed at the queue key (ChaCha20-Poly1305, the header as associated data); nothing of it reads in the clear on disk; a clear, altered or other-key file is refused by name (`ciphertext_bad`). A queue born in the clear under the first tranche is sealed in place at the `register` gesture (act `queue.encrypted`).
- **The queue key**: `HOME/keys/queue.key` — 32 bytes, 0600, founded at the vault by `triade proposals register`, never by the server, never replaced; the `zetaos-mcp` launcher opens it read-only before the sandbox and hands it to the server through inherited descriptor 3 (`TRIADE_QUEUE_KEY_FD`, `--preserve-fds 3`: no vault path is visible in the sandbox); without bubblewrap, the server reads it at the vault before laying its guard; missing or badly laid, the launch is refused by name (`no_queue_key`, `bad_queue_key`).
- **The session quota**: `--session-quota N` at the server's launch (200 by default, 1 to 1,000) bounds the acceptances of one launch; beyond it, `quota_session` until the next launch; the launch's balance (`accepted`, `refused`, `quota`) enters the call log when the standard input closes.
- **In the sandbox**: under bubblewrap (Layer 1.3.2 and later), the queue directory is bound **read-write, it alone**, over the home bound read-only; `/usr`, `/etc` and the core's package read-only, `/tmp` ephemeral, network closed. Without bubblewrap, the server's guard alone holds: every write open outside the queue's named paths is refused, named.
- **The bounds** (code constants, `MAX_PENDING`, `MAX_PENDING_BYTES`, `REFUSALS_ROTATE_BYTES`): at most 1,000 queued items or 64 MiB; a call log of two 1-MiB generations — two full generations close the queue (`log_full`) until the gathering.
- **The end**: `refusals.jsonl` is emptied at the gathering (`collect`) and `refusals.1.jsonl` erased; `state.json` is reborn from the gathering when unreadable; judged proposals remain in `done/` until the holder's **purge** (section 11), which erases only what the journal judged, after random rewriting. A program of the same account reads the vault, hence the queue key: it may read the proposals and erase one before judgement — the call log keeps the trace of the call that laid it, not its content — said in threat model v1.6, sections 5 and 7.

## 9. Les clés de proposition — le cycle de vie · The proposal keys — the life cycle

- **Provisionnement** : `triade propose keygen` — 32 octets en 0600, création exclusive, dans le bac de l'agent, jamais au domicile ; l'agent signe dans son bac (`triade propose sign`), son compteur de séquence aussi.
- **Inscription** : `triade proposals register` écrit la clé publique au **registre local** `agents.json` (dossier de la file) et consigne l'acte signé `agent.registered` au journal.
- **Rotation** : `keygen` puis `register --replace` sous le même identifiant — un nouvel acte `agent.registered` au journal, l'ancienne clé quitte le registre ; le compteur de séquence continue, l'aléa change à chaque proposition.
- **Révocation** : `triade proposals revoke` — acte signé `agent.revoked` au journal ; toute nouvelle proposition de l'agent se refuse (`revoked`), et une proposition déposée avant la révocation ne se contresigne plus — elle reste en file jusqu'au refus motivé du porteur (`reject --reason`, acte `proposal.rejected`).
- **Portée** : un agent, un identifiant, une clé ; types et flux permis inscrits au registre ; aucune clé de proposition ne signe un manifeste.
- **« Au registre »** : le **registre local des agents** (`agents.json`) n'est pas le **registre public de transparence** (Rekor) — deux choses que rien ne lie, désormais nommées à part.
- **Le signataire distinct** : `triade proposals register-signer NOM --pubkey HEX` inscrit un second humain au registre (acte `signer.registered`) ; dès lors `accept` exige SA contresignature — `triade proposals countersign ID --key FICHIER` signe `triade/countersign/v1|id|agent|pseq` de sa clé (fichier `pending/<id>.countersign`, 0600, création exclusive ; une clé autre que la sienne se refuse : `bad_signer_key`), vérifiée à sa clé inscrite avant toute écriture (`countersigner_missing`, `countersigner_bad`) ; l'acte porte `signer` et `csig` ; `revoke-signer` (acte `signer.revoked`) rend le porteur seul. Sa clé vit hors du domicile et hors du bac de l'agent, comme celle d'un agent.

- **Provisioning**: `triade propose keygen` — 32 bytes at 0600, exclusive creation, in the agent's sandbox, never in the home; the agent signs in its sandbox (`triade propose sign`), its sequence counter too.
- **Registering**: `triade proposals register` writes the public key to the **local registry** `agents.json` (the queue directory) and records the signed act `agent.registered` in the journal.
- **Rotation**: `keygen` then `register --replace` under the same identifier — a new `agent.registered` act in the journal, the former key leaves the registry; the sequence counter continues, the nonce changes at every proposal.
- **Revocation**: `triade proposals revoke` — the signed act `agent.revoked` in the journal; any new proposal of the agent is refused (`revoked`), and a proposal laid before the revocation is no longer countersigned — it stays queued until the holder's motivated refusal (`reject --reason`, act `proposal.rejected`).
- **Scope**: one agent, one identifier, one key; allowed types and streams registered; no proposal key ever signs a manifest.
- **"At the registry"**: the **local registry of agents** (`agents.json`) is not the **public transparency log** (Rekor) — two things nothing links, now named apart.
- **The distinct signer**: `triade proposals register-signer NAME --pubkey HEX` registers a second human (act `signer.registered`); from then on `accept` requires ITS countersignature — `triade proposals countersign ID --key FILE` signs `triade/countersign/v1|id|agent|pseq` with its key (file `pending/<id>.countersign`, 0600, exclusive creation; a key other than its own is refused: `bad_signer_key`), verified at its registered key before any writing (`countersigner_missing`, `countersigner_bad`); the act bears `signer` and `csig`; `revoke-signer` (act `signer.revoked`) leaves the holder alone. Its key lives outside the home and outside the agent's sandbox, as an agent's does.

## 10. La contresignature — une preuve de supervision, liée aux octets signés · The countersignature — a proof of oversight, bound to the signed bytes

`triade proposals accept` fait entrer l'entrée proposée au journal par la voie ordinaire, puis écrit l'acte **`proposal.countersigned`** — une entrée du journal signé (signée par la graine d'identité au scellement suivant, ancrée avec tout scellement) portant `id` (seize hexes de l'empreinte SHA-256 de la forme signée), `agent`, `pseq`, `nonce`, `sig` (la signature de l'agent), `entry_seq` (le numéro de l'entrée), `type` et `stream` ; son horodatage est celui de l'entrée. `triade entry-proof` prouve l'acte seul, sans les charges. **Ce qui est vu est ce qui est signé** : la liste du porteur rend chaque proposition et son `id` ; `accept` relit le fichier, revalide le schéma et revérifie la signature à la clé inscrite avant d'écrire l'acte ; un fichier altéré entre la liste et la contresignature ne se contresigne pas. La preuve cryptographique de supervision que cela constitue se lit au modèle de menace v1.6, section 7.4.

**À deux, quand un signataire distinct est inscrit.** Sa contresignature porte sur `id`, `agent` et `pseq` ; l'acte l'enregistre (`signer`, `csig`) à côté de la signature de l'agent et du scellement du porteur : un tiers vérifie que deux humains, de deux clés distinctes, ont laissé entrer la proposition — ce qui est vu est signé, par deux.

`triade proposals accept` lets the proposed entry into the journal by the ordinary route, then writes the act **`proposal.countersigned`** — an entry of the signed journal (signed by the identity seed at the next seal, anchored with every seal) carrying `id` (sixteen hexes of the SHA-256 digest of the signed form), `agent`, `pseq`, `nonce`, `sig` (the agent's signature), `entry_seq` (the entry's number), `type` and `stream`; its timestamp is the entry's. `triade entry-proof` proves the act alone, without the payloads. **What is seen is what is signed**: the holder's list renders each proposal and its `id`; `accept` re-reads the file, re-validates the schema and re-verifies the signature against the registered key before writing the act; a file altered between the listing and the countersignature is not countersigned. The cryptographic proof of oversight this constitutes reads in threat model v1.6, section 7.4.

**By two, once a distinct signer is registered.** Its countersignature bears on `id`, `agent` and `pseq`; the act records it (`signer`, `csig`) beside the agent's signature and the holder's sealing: a third party verifies that two humans, of two distinct keys, let the proposal in — what is seen is signed, by two.

## 11. La purge — nul effacement sans jugement · The purge — no erasure without a judgement

`triade proposals purge [--older-than SECONDES] [--dry-run]` ne touche qu'à `done/` : un fichier s'y efface seulement si le journal tient un acte `proposal.countersigned` ou `proposal.rejected` à son identifiant, après réécriture aléatoire de même longueur et synchronisation ; un fichier jugé sans acte reste (`kept_unjudged`), un fichier en clair ou illisible reste (`undecryptable`) ; l'âge demandé se mesure à l'horodatage de l'acte ; chaque purge entre au journal (acte `proposals.purged`). La destruction vaut celle du système de fichiers — dite telle.

`triade proposals purge [--older-than SECONDS] [--dry-run]` touches `done/` only: a file vanishes there only if the journal holds an act `proposal.countersigned` or `proposal.rejected` at its identifier, after a random rewriting of the same length and a synchronisation; a judged file with no act stays (`kept_unjudged`), a clear or unreadable file stays (`undecryptable`); the asked age measures the act's timestamp; every purge enters the journal (act `proposals.purged`). The destruction is worth the file system's — said so.

## 12. Les témoins d'équivocation · The equivocation witnesses

`triade proposals witnesses [--out F]` exporte le manifeste des témoins — chaque acte `proposal.countersigned` (agent, séquence, identifiant, signature de l'agent), trié, scellé par un condensat et signé par la clef du journal (`triade/witnesses/v1` ; acte `witnesses.exported`). `triade proposals check-witnesses A B [--expect-pubkey-a HEX] [--expect-pubkey-b HEX]` est la lecture du tiers : tout (agent, séquence) commun qui dit deux identifiants est une équivocation, les deux signatures à l'appui — code de sortie 3.

`triade proposals witnesses [--out F]` exports the witnesses' manifest — every `proposal.countersigned` act (agent, sequence, identifier, the agent's signature), sorted, sealed by a digest and signed by the journal's key (`triade/witnesses/v1`; act `witnesses.exported`). `triade proposals check-witnesses A B [--expect-pubkey-a HEX] [--expect-pubkey-b HEX]` is the third party's reading: any shared (agent, sequence) telling two identifiers is an equivocation, both signatures in support — exit code 3.
