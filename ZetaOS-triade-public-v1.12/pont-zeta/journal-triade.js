'use strict';
/* journal-triade.js — LE PROCESSUS UTILITAIRE DU COMPAGNON : lui seul lance le cœur, jamais le processus principal.
 *
 * Le plan (D0/D2) : « Zeta écrit ses actes système de démarrage par le SDK (append) ; écritures
 * différées après le premier affichage, groupées, via le SDK/utilityProcess ». Ici : un
 * processus utilitaire (utilityProcess.fork) qui reçoit un lot d'entrées et les écrit AU
 * JOURNAL TRIADE, dans l'ordre, une par append — la ligne de commande est celle du SDK
 * TypeScript public (triade-sdk.mjs) : --home <domicile> append <type> --stream <flux> --json <charge>.
 * Le moteur est lancé en ASYNCHRONE (spawn) : un spawnSync bloque qui l'appelle — c'est
 * pourquoi le SDK public, synchrone, ne vit pas dans le processus principal.
 *
 * Aucune clé, graine ni jeton ne se lit ici : le cœur lit lui-même la sienne au domicile,
 * hors navigateur, et seul l'append est demandé (scellement et ancrage restent des gestes CLI).
 * Épreuve G014 : ce fichier n'initialise JAMAIS un domicile. */

const { spawn } = require('child_process');

const TYPE = 'zeta.boot';
const FLUX = 'system';
const DELAI_MS = 30000;

/* PUR d'effet de bord — la ligne de commande d'un append, celle du SDK public. */
function argsAppend(home, entree) {
  return ['--home', home, 'append', TYPE, '--stream', FLUX, '--json', JSON.stringify({ atMs: entree.atMs, nom: entree.nom, data: entree.data === undefined ? null : entree.data })];
}

/* PUR d'effet de bord — la commande du moteur : le binaire Rust, ou l'interpréteur Python du cœur public. */
function commande(moteur, binaire) {
  if (moteur === 'triade-rs') return { exe: binaire, prefixe: [] };
  if (moteur === 'python') return { exe: process.env.TRIADE_PYTHON || 'python3', prefixe: ['-m', 'triade'] };
  throw new Error('moteur inconnu : ' + moteur);
}

/* Lancer le cœur une fois, en asynchrone, borné dans le temps. */
function lancer(moteur, binaire, args) {
  return new Promise((resoudre) => {
    const c = commande(moteur, binaire);
    let termine = false;
    const fin = (r) => { if (!termine) { termine = true; resoudre(r); } };
    let fils;
    try { fils = spawn(c.exe, c.prefixe.concat(args), { stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true }); }
    catch (err) { fin({ code: -1, stdout: '', stderr: String(err && err.message || err) }); return; }
    let sortie = '', erreurs = '';
    const garde = setTimeout(() => { try { fils.kill(); } catch (err) { /* parti */ } fin({ code: -2, stdout: sortie, stderr: 'délai dépassé (' + DELAI_MS + ' ms)' }); }, DELAI_MS);
    fils.stdout.on('data', (d) => { sortie += d; });
    fils.stderr.on('data', (d) => { erreurs += d; });
    fils.on('error', (err) => { clearTimeout(garde); fin({ code: -1, stdout: sortie, stderr: String(err && err.message || err) }); });
    fils.on('close', (code) => { clearTimeout(garde); fin({ code, stdout: sortie, stderr: erreurs }); });
  });
}

/* ÉCRIRE un lot — dans l'ordre ; au troisième refus, tout s'arrête (le journal n'accepte pas
 * les trous : un refus nommé vaut mieux que des entrées sautées). */
async function ecrire(message) {
  const resultat = { fin: true, op: 'ecrire', ok: true, n: 0, erreurs: [], recus: [] };
  for (const entree of (message.entrees || [])) {
    const r = await lancer(message.moteur, message.binaire, argsAppend(message.home, entree));
    if (r.code !== 0) {
      resultat.ok = false;
      resultat.erreurs.push({ nom: entree.nom, code: r.code, message: String(r.stderr || r.stdout || '').trim().slice(0, 240) });
      if (resultat.erreurs.length >= 3) break;
      continue;
    }
    resultat.n += 1;
    let recu = null;
    try { recu = JSON.parse(String(r.stdout).trim()); } catch (err) { recu = String(r.stdout).trim().slice(0, 240); }
    resultat.recus.push(recu);
  }
  return resultat;
}

/* VÉRIFIER — lecture seule : le verdict d'intégrité du domicile. */
async function verifier(message) {
  const r = await lancer(message.moteur, message.binaire, ['--home', message.home, 'verify']);
  let verdict = null;
  try { verdict = JSON.parse(String(r.stdout).trim()); } catch (err) { verdict = { brut: String(r.stdout).trim().slice(0, 400) }; }
  return { fin: true, op: 'verify', ok: r.code === 0, code: r.code, verdict, stderr: String(r.stderr || '').trim().slice(0, 240) };
}

/* En processus utilitaire : le parent poste un message, on répond, on finit. */
async function traiter(message) {
  if (!message || typeof message.op !== 'string') return { fin: true, ok: false, raison: 'message-sans-opération' };
  if (message.op === 'ecrire') return ecrire(message);
  if (message.op === 'verify') return verifier(message);
  return { fin: true, ok: false, raison: 'opération-inconnue', op: message.op };
}

/* En processus utilitaire (Electron : parentPort) ou en enfant Node (child_process.fork : le banc) :
 * le parent poste un message, on répond, on finit. */
async function repondre(message, renvoyer) {
  const reponse = await traiter(message);
  try { renvoyer(reponse); } catch (err) { /* le parent est parti */ }
}
if (process.parentPort) {
  process.parentPort.on('message', (e) => repondre(e && e.data, (r) => process.parentPort.postMessage(r)));
} else if (typeof process.send === 'function') {
  process.on('message', (m) => repondre(m, (r) => process.send(r)));
}

module.exports = { argsAppend, commande, lancer, ecrire, verifier, traiter, TYPE, FLUX };
