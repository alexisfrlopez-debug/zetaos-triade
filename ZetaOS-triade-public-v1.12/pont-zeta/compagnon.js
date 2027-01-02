'use strict';
/* compagnon.js — LE CŒUR COMPAGNON DE ZETA (D0) : un module optionnel, un pont agnostique du moteur, des dégradations éprouvées.
 *
 * Le plan du 02/01/2027 (D0) : « binaire triade-rs épinglé par sha256, livré comme module
 * optionnel de Zeta ; le SDK comme pont lecture/écriture ; domicile TRIADE de Zeta HORS du
 * profil du shell ; Zeta sans le compagnon fonctionne à l'identique ; aucune clé, graine ni
 * jeton dans le navigateur ». La pièce commune : le cockpit (D1) lit, le diagnostic (D2) écrit
 * ses actes de démarrage — aucun geste d'autorité ici.
 *
 * LE PONT NE CHOISIT PAS LE MOTEUR — la décision reste au maître, le code la sert :
 *   'triade-rs' : le binaire du module optionnel (modules/triade/triade-rs[.exe]), dont le sha256
 *                 se vérifie avant usage contre l'épingle posée par le canal (SHA256SUMS du
 *                 module) — la règle d'approvisionnement : vérifié avant usage, l'écart consigné ;
 *   'python'    : le cœur Python PUBLIC par sa ligne de commande (python3 -m triade) — ce que
 *                 pilote exactement le SDK TypeScript public (sdk/typescript/triade-sdk.mjs) ;
 *                 sur optique explicite (ZETA_COMPAGNON_MOTEUR=python) : le banc, jamais l'utilisateur ;
 *   null        : mode dégradé = mode ordinaire : Zeta vit à l'identique, rien ne va au journal TRIADE.
 *
 * Le domicile : %USERPROFILE%\.triade-zeta (Windows), ~/.local/share/triade-zeta (ailleurs),
 * hors de %APPDATA%\Zeta. La graine d'identité naît d'un geste CLI hors navigateur
 * (triade-rs init --home …) — jamais ici ; tant que le domicile n'est pas fondé, le
 * compagnon le DIT et se tait (le journal texte de bootlog demeure, lui).
 *
 * AUCUN DISQUE SUR LE CHEMIN CHAUD : au démarrage, Zeta ne fait qu'enregistrer le miroir
 * (configurer + surEntree : de la mémoire) ; le compagnon sonde le disque (binaire, épingle,
 * domicile) au premier pousser(), après le premier affichage.
 *
 * Les écritures ne se font JAMAIS dans le processus principal : le miroir des repères du
 * démarrage part au processus utilitaire journal-triade.js (utilityProcess.fork), après le
 * premier affichage, groupés ; le moteur y est lancé en asynchrone, une entrée par append,
 * le JSON du cœur en retour. */

const fs = require('fs');
const path = require('path');
const os = require('os');
const crypto = require('crypto');

const PLATEFORME = (process.platform === 'win32') ? 'win32' : ((process.platform === 'linux') ? 'linux' : '');
const NOM_BINAIRE = PLATEFORME === 'win32' ? 'triade-rs.exe' : 'triade-rs';
const ATTENTE_MAX = 2000;

let modulesDir = () => '';
let domicile = null;
let moteurDemande = null;
let sondeFaite = false;
let etat = { moteur: null, binaire: false, epingle: 'absente', sha256: null, domicile: 'inconnu', chemin: null };
let enAttente = [];
let dernierRapport = null;
let forkFn = null;     /* l'injection : le banc passe un fork Node ; Zeta passe utilityProcess.fork */
let enfant = null;

/* PUR — le chemin du domicile TRIADE de Zeta, hors du profil du shell. */
function cheminDomicile(plateforme, home) {
  if (plateforme === 'win32') return path.join(home, '.triade-zeta');
  return path.join(home, '.local', 'share', 'triade-zeta');
}

/* PUR — l'épingle d'un fichier dans un SHA256SUMS (format sha256sum : empreinte, deux espaces, nom). */
function epingleDans(texte, nom) {
  for (const ligne of String(texte || '').split(/\r?\n/)) {
    const m = /^([0-9a-f]{64})\s+\*?(.+)$/.exec(ligne.trim());
    if (m && m[2].trim() === nom) return m[1];
  }
  return null;
}

function dossierExiste(p) { try { return fs.statSync(p).isFile(); } catch (err) { return false; } }
function lireFichier(p) { try { return fs.readFileSync(p, 'utf8'); } catch (err) { return ''; } }
function sha256Fichier(p) {
  try { return crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex'); } catch (err) { return null; }
}
/* Le domicile est fondé quand sa clé publique de signature est posée (la graine elle-même ne se lit jamais ici). */
function domicileFonde(d) { return !!d && dossierExiste(path.join(d, 'keys', 'identity.pub')); }

/* La configuration SANS disque (au démarrage) : où vit le module, quel domicile, quel moteur demandé. */
function configurer(opts) {
  opts = opts || {};
  if (opts.modulesDir) modulesDir = opts.modulesDir;
  if (opts.fork) forkFn = opts.fork;
  if (opts.home !== undefined) domicile = opts.home;
  if (opts.moteur !== undefined) moteurDemande = opts.moteur || null;
  return { modulesDir: modulesDir(), home: domicile === null ? null : domicile, moteurDemande };
}

/* La sonde (disque) : le binaire est-il là, conforme à son épingle ; le domicile est-il fondé. Une seule fois. */
function sonder() {
  if (sondeFaite) return etat;
  sondeFaite = true;
  const home = (domicile === null) ? cheminDomicile(PLATEFORME, os.homedir()) : domicile;
  domicile = home;
  const dossier = modulesDir() ? path.join(modulesDir(), 'triade') : '';
  const binaire = dossier ? path.join(dossier, NOM_BINAIRE) : '';
  const existe = !!(binaire && dossierExiste(binaire));
  let epingle = 'absente', sha = null, attendu = null;
  if (existe) {
    attendu = epingleDans(lireFichier(path.join(dossier, 'SHA256SUMS')), NOM_BINAIRE);
    sha = sha256Fichier(binaire);
    epingle = !attendu ? 'absente' : (sha === attendu ? 'conforme' : 'écart');
  }
  const demande = moteurDemande || process.env.ZETA_COMPAGNON_MOTEUR || null;
  let moteur = null;
  if (existe && epingle === 'conforme') moteur = 'triade-rs';
  else if (demande === 'python') moteur = 'python';
  etat = { moteur, binaire: existe, epingle, sha256: sha, attendu, domicile: domicileFonde(home) ? 'fondé' : 'à fonder', chemin: home };
  return etat;
}

/* L'ouverture complète (le banc, les sondes) : configurer puis sonder. */
function init(opts) { configurer(opts); sondeFaite = false; enAttente = []; return sonder(); }

/* Ce que le compagnon dit de lui (une ligne, lue par le maître au journal de démarrage). */
function diagnostic() {
  const e = Object.assign({}, sonder());
  let texte;
  if (e.moteur === 'triade-rs') texte = 'triade-rs (' + (e.sha256 ? e.sha256.slice(0, 12) : '?') + '…, sha256 conforme à l\u2019épingle)';
  else if (e.moteur === 'python') texte = 'python (le cœur public par sa ligne de commande — mode banc)';
  else if (e.binaire && e.epingle === 'écart') texte = 'REFUSÉ : le binaire triade-rs ne porte pas le sha256 épinglé (écart consigné : ' + String(e.sha256).slice(0, 12) + '… ≠ ' + String(e.attendu).slice(0, 12) + '…)';
  else if (e.binaire && e.epingle === 'absente') texte = 'REFUSÉ : aucun SHA256SUMS n\u2019épingle le binaire triade-rs (règle d\u2019approvisionnement)';
  else texte = 'absent — mode dégradé = mode ordinaire';
  if (e.moteur && e.domicile !== 'fondé') texte += ' ; domicile ' + e.chemin + ' à fonder (geste CLI : triade-rs init --home …)';
  return { moteur: e.moteur, texte, etat: e };
}

/* Le miroir : chaque repère du démarrage (bootlog.surEntree) attend ici, en mémoire — toujours :
 * le moteur ne se connaît qu'après la sonde. */
function memorise(entree) {
  if (!entree) return;
  enAttente.push({ atMs: entree.atMs, nom: entree.nom, data: entree.data === undefined ? null : entree.data });
  while (enAttente.length > ATTENTE_MAX) enAttente.shift();
}

/* Le fork par défaut : le processus utilitaire d'Electron (jamais le navigateur, jamais une clé). */
function forkElectron(fichier) {
  const { utilityProcess } = require('electron');
  return utilityProcess.fork(fichier, [], { stdio: 'ignore', serviceName: 'journal-triade' });
}

/* Pousser ce qui attend au journal TRIADE — après le premier affichage. rend une promesse
 * { ok, n, erreurs } ; en mode dégradé { ok: false, raison } sans rien lancer. */
function pousser() {
  sonder();
  if (!etat.moteur) { enAttente = []; return Promise.resolve({ ok: false, raison: 'compagnon-absent' }); }
  if (etat.domicile !== 'fondé') return Promise.resolve({ ok: false, raison: 'domicile-à-fonder', en_attente: enAttente.length });
  if (!enAttente.length) return Promise.resolve({ ok: true, n: 0, erreurs: [] });
  const lot = enAttente; enAttente = [];
  return parler({ op: 'ecrire', moteur: etat.moteur, binaire: path.join(modulesDir(), 'triade', NOM_BINAIRE), home: domicile, entrees: lot })
    .then((r) => { dernierRapport = r; return r; })
    .catch((err) => ({ ok: false, raison: 'processus-utilitaire', message: String(err && err.message || err), n: 0, erreurs: [] }));
}

/* Lire, en lecture seule : le verdict d'intégrité du domicile (verify) — la porte du cockpit (D1). */
function verifier() {
  sonder();
  if (!etat.moteur || etat.domicile !== 'fondé') return Promise.resolve({ ok: false, raison: etat.moteur ? 'domicile-à-fonder' : 'compagnon-absent' });
  return parler({ op: 'verify', moteur: etat.moteur, binaire: path.join(modulesDir(), 'triade', NOM_BINAIRE), home: domicile });
}

/* Parler au processus utilitaire : un enfant à la fois, les messages en ordre. Accepte le
 * fork d'Electron (postMessage / 'message') et celui de Node (send / 'message') — le banc. */
function parler(message) {
  return new Promise((resoudre, rejeter) => {
    const demarrer = () => {
      try { enfant = (forkFn || forkElectron)(path.join(__dirname, 'journal-triade.js')); }
      catch (err) { rejeter(err); return null; }
      enfant.on('message', (m) => {
        if (m && m.fin) { const r = m; const c = enfant; enfant = null; try { c.kill(); } catch (err) { /* parti */ } resoudre(r); }
      });
      enfant.on('exit', (code) => { if (enfant) { enfant = null; rejeter(new Error('journal-triade a quitté (code ' + code + ')')); } });
      return enfant;
    };
    const c = enfant || demarrer();
    if (!c) return;
    try { if (c.postMessage) c.postMessage(message); else c.send(message); }
    catch (err) { enfant = null; rejeter(err); }
  });
}

function attente() { return enAttente.length; }
function rapport() { return dernierRapport; }

module.exports = { init, configurer, sonder, diagnostic, memorise, pousser, verifier, attente, rapport, cheminDomicile, epingleDans, NOM_BINAIRE };
