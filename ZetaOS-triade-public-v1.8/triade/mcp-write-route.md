# Modèle de menace — la voie d'écriture du serveur MCP (ouverte, gouvernée — première tranche)
# Threat model — the MCP server's write route (open, governed — first tranche)

**Statut · Status : ouverte en première tranche depuis le 31 décembre 2026, sur « go » de la direction du projet.** Fermée par
défaut : le serveur `triade-mcp` expose le journal en lecture seule et sans clé, et un dossier de file donné AU LANCEMENT
(`--proposals DOSSIER`) est la seule chose qui l'ouvre. Alors un agent inscrit au registre peut **proposer** une entrée, signée de
SA clé de proposition ; elle entre dans une file HORS du journal ; le porteur seul **contresigne**. La présente pièce dit ce
que la première tranche ouvre, les contrôles implémentés et éprouvés, ce qui reste fermé, et les résidus.
**Status: open as a first tranche since December 31, 2026, on the project leadership's "go".** Closed by default: the `triade-mcp`
server exposes the journal read-only and keyless, and a queue directory given AT LAUNCH (`--proposals DIR`) is the only thing
that opens it. Then an agent registered at the registry may **propose** an entry, signed with ITS proposal key; it enters a queue
OUTSIDE the journal; the holder alone **countersigns**. This piece tells what the first tranche opens, the controls implemented
and proven, what stays closed, and the residues.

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

**Ce qu'exigerait la suite** : un signataire distinct du porteur sur la même machine, hors du bac de l'agent ; des quotas par
session, pas seulement par agent ; des témoins d'équivocation ; et une révision datée de la présente pièce.

**What is open**: the entry proposal, under section 4's controls, in both implementations (the Python server and the Rust
server — the same tool, the same refusals to the byte, one queue read by both command lines). **What stays closed**: sealing,
creating, resuming or destroying a session, anchoring — and any call to the route on a server launched without a directory.

**What a later tranche would require**: a signer distinct from the holder, on the same machine, outside the agent's sandbox;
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

**Les épreuves du harnais Rust (31 décembre 2026, douzième session).** `triade-rs/tests/proposals.rs` : vingt-quatre épreuves Rust de la voie d'écriture, miroir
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

**The Rust harness's trials (December 31, 2026, twelfth session).** `triade-rs/tests/proposals.rs`: twenty-four Rust trials of the write route, a mirror of the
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
