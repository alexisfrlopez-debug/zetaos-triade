#!/usr/bin/env node
'use strict';
/* test-pont-zeta.js — LE TEST PUBLIC DU PONT ZETA ⇄ TRIADE (D0), jouable hors Zeta.
 *
 * Les DEUX fichiers du pont (../pont-zeta/compagnon.js, ../pont-zeta/journal-triade.js) sont les
 * mêmes octets que ceux de l'application ; ce test reprend, assertion pour assertion, les
 * épreuves du pont de la sonde interne (absent, faux moteur non épinglé : REFUSÉ, épinglé :
 * servi, domicile à fonder : rien lancé) — les tests externes se font ainsi dans les mêmes
 * conditions que les tests internes.
 *
 *   node tests-zeta/test-pont-zeta.js
 *     → le faux moteur seul. Aucune clé, aucun réseau, aucun vrai journal.
 *   TRIADE_RS=<binaire> TRIADE_RS_SUMS=<SHA256SUMS publié> node tests-zeta/test-pont-zeta.js
 *     → + le VRAI binaire (construit depuis les sources, ou téléchargé d'une parution) :
 *       l'épingle est refusée si elle est fausse, le binaire servi si elle est juste. Toujours
 *       aucune clé créée.
 *   TRIADE_RS_JETABLE=1 en plus
 *     → + le vrai journal : `init` fonde un domicile JETABLE (une clé d'épreuve, dans un dossier
 *       temporaire détruit à la fin), trois entrées s'écrivent, `verify` les tient, un journal
 *       ALTÉRÉ est refusé. L'opt-in est exigé : créer une clé, même jetable, est le geste G014.
 *
 * Sortie : TEST_PONT_OK {json} ; code 1 au premier défaut. */

const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const assert = require('assert');
const { fork } = require('child_process');

const compagnon = require('../pont-zeta/compagnon');
const journal = require('../pont-zeta/journal-triade');

const sha256 = (p) => crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex');

(async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'triade-pont-'));
  const sortir = { plateforme: process.platform, node: process.version.split('.')[0] };
  try {
    const modulesDir = () => path.join(dir, 'modules');
    const home = path.join(dir, 'home');
    const opts = { modulesDir, home, moteur: null, fork: (f) => fork(f) };

    /* 1. LE CŒUR ABSENT — mode dégradé = mode ordinaire : rien ne se lance */
    assert.strictEqual(compagnon.init(opts).moteur, null, 'sans binaire, aucun moteur');
    assert.ok(/absent/.test(compagnon.diagnostic().texte), 'le compagnon dit son absence');
    compagnon.memorise({ atMs: 1, nom: 'a' });
    assert.strictEqual((await compagnon.pousser()).raison, 'compagnon-absent', 'rien lancé, la raison est nommée');
    sortir.coeur_absent = 'compagnon-absent';

    /* 2. LE FAUX MOTEUR — un script qui imite la ligne de commande du cœur et rend un reçu FACTICE.
     *    Jamais mêlé à un journal réel : il n'en fonde pas. */
    const dmod = path.join(modulesDir(), 'triade');
    const marque = path.join(dir, 'faux-appels.log');
    if (process.platform === 'win32') {
      sortir.faux_moteur = 'non joué sous Windows (le faux moteur est un script sh) — la section 3 (vrai binaire) se joue';
    } else {
    fs.mkdirSync(dmod, { recursive: true });
    const faux = path.join(dmod, compagnon.NOM_BINAIRE);
    fs.writeFileSync(faux, '#!/bin/sh\n# FAUX moteur (test public du pont) : imite la ligne de commande du cœur, rend un reçu FACTICE\nprintf x >> "' + marque + '"\nprintf \'{"ok":true,"factice":true}\\n\'\n', { mode: 0o755 });
    assert.strictEqual(compagnon.init(opts).moteur, null, 'non épinglé, le binaire n\u2019est pas servi');
    assert.ok(/REFUSÉ/.test(compagnon.diagnostic().texte) && /SHA256SUMS/.test(compagnon.diagnostic().texte), 'sans épingle : REFUSÉ, dit');
    fs.writeFileSync(path.join(dmod, 'SHA256SUMS'), sha256(faux) + '  ' + compagnon.NOM_BINAIRE + '\n');
    const accepte = compagnon.init(opts);
    assert.strictEqual(accepte.moteur, 'triade-rs', 'épinglé : servi');
    assert.strictEqual(accepte.epingle, 'conforme');
    assert.strictEqual(accepte.domicile, 'à fonder', 'le domicile n\u2019est pas fondé : dit');
    assert.strictEqual((await compagnon.pousser()).raison, 'domicile-à-fonder', 'rien lancé sans domicile fondé');
    assert.ok(!fs.existsSync(marque), 'aucun processus n\u2019a tourné');
    /* la clé PUBLIQUE seule suffit au pont : ce test n\u2019en crée aucune */
    fs.mkdirSync(path.join(home, 'keys'), { recursive: true });
    fs.writeFileSync(path.join(home, 'keys', 'identity.pub'), 'faux-publique-de-test');
    compagnon.init(opts);
    for (let i = 0; i < 5; i++) compagnon.memorise({ atMs: i, nom: 'repere-' + i });
    const r = await compagnon.pousser();
    assert.strictEqual(r.ok, true, 'les cinq append du faux moteur passent');
    assert.strictEqual(r.n, 5);
    assert.strictEqual(fs.readFileSync(marque, 'utf8').length, 5, 'cinq lancements, un par entrée');
    assert.ok(r.recus.every((x) => x && x.factice === true), 'chaque reçu porte la marque du factice');
    assert.strictEqual((await compagnon.verifier()).ok, true);
    sortir.faux_moteur = { entrees: r.n, recus_factices: true };
    }

    /* 3. LE VRAI BINAIRE — construit depuis les sources publiques, ou téléchargé d\u2019une parution ;
     *    servi seulement s\u2019il porte l\u2019empreinte PUBLIÉE. */
    const binaire = process.env.TRIADE_RS, sommes = process.env.TRIADE_RS_SUMS;
    if (binaire && sommes) {
      assert.ok(fs.existsSync(binaire), 'TRIADE_RS : fichier introuvable');
      assert.ok(fs.existsSync(sommes), 'TRIADE_RS_SUMS : fichier introuvable');
      const nom = compagnon.NOM_BINAIRE;
      const attendu = compagnon.epingleDans(fs.readFileSync(sommes, 'utf8'), nom);
      assert.ok(attendu, 'le SHA256SUMS publié épingle ' + nom);
      const reel = sha256(binaire);
      assert.strictEqual(reel, attendu, 'le binaire ne porte pas l\u2019empreinte publiée : ne pas s\u2019en servir');
      /* 3a. une épingle FAUSSE : le binaire est REFUSÉ — l'écart est dit */
      const fauxD = path.join(dir, 'faux-module', 'triade');
      fs.mkdirSync(fauxD, { recursive: true });
      fs.copyFileSync(binaire, path.join(fauxD, nom));
      fs.chmodSync(path.join(fauxD, nom), 0o755);
      fs.writeFileSync(path.join(fauxD, 'SHA256SUMS'), '0'.repeat(64) + '  ' + nom + '\n');
      const refuse = compagnon.init({ modulesDir: () => path.dirname(fauxD), home: path.join(dir, 'h-refuse'), fork: (f) => fork(f) });
      assert.strictEqual(refuse.moteur, null, 'empreinte en écart : aucun moteur');
      assert.ok(/REFUSÉ/.test(compagnon.diagnostic().texte) && /écart/.test(compagnon.diagnostic().texte), 'l\u2019écart est dit');
      /* 3b. l'épingle PUBLIÉE : le binaire est servi */
      const vraiD = path.join(dir, 'vrai-module', 'triade');
      fs.mkdirSync(vraiD, { recursive: true });
      fs.copyFileSync(binaire, path.join(vraiD, nom));
      fs.chmodSync(path.join(vraiD, nom), 0o755);
      fs.writeFileSync(path.join(vraiD, 'SHA256SUMS'), attendu + '  ' + nom + '\n');
      const servi = compagnon.init({ modulesDir: () => path.dirname(vraiD), home: path.join(dir, 'h-vrai'), fork: (f) => fork(f) });
      assert.strictEqual(servi.moteur, 'triade-rs', 'l\u2019épingle publiée sert le binaire');
      assert.strictEqual(servi.epingle, 'conforme');
      assert.strictEqual(servi.sha256, attendu, 'l\u2019empreinte servie est l\u2019empreinte publiée');
      sortir.vrai_binaire = { sha256: attendu, epingle: 'conforme', epingle_fausse: 'REFUSÉ (écart dit)' };
      /* 3c. le vrai journal — seulement sur l'opt-in G014 : `init` crée une clé (jetable) */
      if (process.env.TRIADE_RS_JETABLE === '1') {
        const hv = path.join(dir, 'home-vrai');
        const cheminBinaire = path.join(vraiD, nom);
        const fonde = await journal.lancer('triade-rs', cheminBinaire, ['--home', hv, 'init']);
        assert.strictEqual(fonde.code, 0, 'le vrai binaire fonde le domicile jetable : ' + String(fonde.stderr || fonde.stdout).slice(0, 240));
        compagnon.init({ modulesDir: () => path.dirname(vraiD), home: hv, fork: (f) => fork(f) });
        for (let i = 0; i < 3; i++) compagnon.memorise({ atMs: i, nom: 'repere-' + i });
        const rv = await compagnon.pousser();
        assert.strictEqual(rv.ok, true, 'trois entrées au vrai journal : ' + JSON.stringify(rv.erreurs).slice(0, 300));
        assert.strictEqual(rv.n, 3);
        assert.ok(rv.recus.every((x) => x && x.ok === true && x.factice === undefined), 'aucun reçu factice : ceux du vrai cœur');
        assert.strictEqual((await compagnon.verifier()).ok, true, 'le vrai journal se vérifie');
        /* le contrôle négatif : un journal ALTÉRÉ est refusé */
        const dossierJournal = path.join(hv, 'journal');
        const segment = fs.readdirSync(dossierJournal).filter((f) => f.endsWith('.jl')).sort()[0];
        assert.ok(segment, 'un segment de journal existe');
        const fichierSegment = path.join(dossierJournal, segment);
        const original = fs.readFileSync(fichierSegment, 'utf8');
        const alteration = original.replace(/[0-9a-f]/, (c) => (c === '0' ? '1' : '0'));
        assert.notStrictEqual(alteration, original, 'l\u2019altération a porté');
        fs.writeFileSync(fichierSegment, alteration);
        assert.strictEqual((await compagnon.verifier()).ok, false, 'un journal altéré est REFUSÉ par verify');
        sortir.vrai_binaire.journal = { entrees: rv.n, verify: true, journal_altere: 'refusé' };
      } else {
        sortir.vrai_binaire.journal = 'non joué (TRIADE_RS_JETABLE absent : aucune clé jetable n\u2019est créée — G014)';
      }
    } else {
      sortir.vrai_binaire = 'non joué (TRIADE_RS et TRIADE_RS_SUMS absents)';
    }

    console.log('TEST_PONT_OK ' + JSON.stringify(sortir));
  } finally {
    try { fs.rmSync(dir, { recursive: true, force: true }); } catch (err) { /* déjà parti */ }
  }
  process.exit(0);
})().catch((e) => {
  console.error('TEST_PONT_ECHEC ' + (e && e.message || e));
  process.exit(1);
});
