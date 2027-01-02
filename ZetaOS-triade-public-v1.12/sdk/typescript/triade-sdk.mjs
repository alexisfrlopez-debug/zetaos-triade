// TRIADE v2 — le SDK TypeScript : une porte d'entrée minimale, par la ligne de commande du cœur · the TypeScript SDK: a minimal gateway, through the core's command line.
//
// FR — Aucune garantie n'est ajoutée ici : le SDK pilote `python3 -m triade` (JSON en sortie), garde le domicile entre les gestes,
// et rend les refus par une exception portant le code de sortie et le message du cœur. Il faut le cœur Python installé
// (`triade` importable par l'interpréteur nommé à la variable d'environnement `TRIADE_PYTHON`, `python3` par défaut).
// EN — No guarantee is added here: the SDK drives `python3 -m triade` (JSON output), keeps the home between moves, and surfaces
// refusals as an exception carrying the core's exit code and message. It needs the Python core installed (`triade` importable by
// the interpreter named in the `TRIADE_PYTHON` environment variable, `python3` by default).
//
//   import { Triade, TriadeError } from "./triade-sdk.mjs";
//   const t = await Triade.init("~/.local/share/triade-demo");
//   const e = await t.append("agent.act", { tool: "search", ok: true });   // { seq, hash, … }
//   await t.seal();                                                       // une preuve n'existe que dans un segment scellé · a proof exists only in a sealed segment
//   if (!(await t.verify())) throw new Error("journal not verified");
//   const ok = await Triade.verifyProof(await t.proof(e.seq), await t.publicKey());   // le geste du tiers · the third party's move
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export class TriadeError extends Error {
  constructor(code, message) { super(message); this.name = "TriadeError"; this.code = code; }
}

function expand(p) { return p.replace(/^~(?=$|\/)/, os.homedir()); }   // « ~ » au domicile · "~" to the home directory

function core(home, args) {
  const py = process.env.TRIADE_PYTHON || "python3";
  const r = spawnSync(py, ["-m", "triade", "--home", expand(home), ...args], { encoding: "utf8" });
  const out = (r.stdout || "").trim();
  if (r.status !== 0) throw new TriadeError(r.status ?? -1, (r.stderr || out || "triade exited without a message").trim());
  if (!out) return null;
  try { return JSON.parse(out); } catch { return out; }
}

export class Triade {
  constructor(home) { this.home = home; }

  /** Fonde un domicile neuf (identité de signature, enveloppe de session en fichier) · founds a fresh home (signing identity, file-based session envelope). */
  static async init(home, { allowEphemeral = false } = {}) {
    const t = new Triade(home);
    core(home, allowEphemeral ? ["init", "--allow-ephemeral"] : ["init"]);
    return t;
  }

  /** Une entrée au journal ; la rend (numéro, hachage) · an entry to the journal; returns it (number, hash). */
  async append(type, payload = null, stream = "system") {
    return core(this.home, ["append", type, "--stream", stream, "--json", JSON.stringify(payload ?? {})]);
  }

  /** Scelle le segment actif ; rend le manifeste signé · seals the active segment; returns the signed manifest. */
  async seal() { return core(this.home, ["seal"]); }

  /** Revérifie tout · re-verifies everything. */
  async verify() { return core(this.home, ["verify"]).ok === true; }

  /** La tête du journal · the journal's head. */
  async head() { const a = core(this.home, ["anchor"]); return { seq: a.head_seq, hash: a.head_hash }; }

  /** La preuve d'inclusion d'une entrée seule · the inclusion proof of one entry alone. */
  async proof(seq) { return core(this.home, ["proof", String(seq)]); }

  /** La clé publique de signature, en hexadécimal · the signing public key, hexadecimal. */
  async publicKey() { return core(this.home, ["key"]); }

  /** Vérifie une preuve contre une clé publique donnée — le geste du tiers · verifies a proof against a given public key — the third party's move. */
  static async verifyProof(proof, pubkeyHex) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "triade-proof-"));
    const f = path.join(dir, "proof.json");
    fs.writeFileSync(f, JSON.stringify(proof));
    try { core(".", ["verify-proof", f, "--pubkey", pubkeyHex]); return true; }
    catch (e) { if (e instanceof TriadeError && e.code === 1) return false; throw e; }   // code 1 : le verdict « ne se vérifie pas » · code 1: the 'does not verify' verdict
    finally { fs.rmSync(dir, { recursive: true, force: true }); }
  }

  /** Un seul coup d'œil : tête, vérification, clé publique · one glance: head, verification, public key. */
  async status() { return { head: await this.head(), verified: await this.verify(), publicKey: await this.publicKey() }; }
}
