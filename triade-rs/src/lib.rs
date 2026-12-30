//! Le cœur TRIADE au format 2, en Rust — l'implantation de la branche agents.
//!
//! Ce que cette implantation **lit** et **vérifie** : le JSON canonique (RFC 8785) au
//! sous-ensemble I-JSON du format, les hachages à domaine séparé, l'arbre de Merkle et ses
//! preuves, le chaînage des entrées et des manifestes, les signatures Ed25519 (pure et
//! préhachée), le chiffrement XChaCha20-Poly1305, la dérivation HKDF-SHA-256 — et le journal
//! lui-même, **en lecture seule** : jamais la graine de signature, jamais l'enveloppe des
//! sessions, aucun fichier écrit.
//!
//! Le juge de paix entre implantations est la suite gelée (`conformity/vectors/`) : les
//! épreuves d'intégration de ce crate la lisent et exigent l'égalité octet pour octet.
//!
//! -----
//!
//! The TRIADE core at format 2, in Rust — the agents branch's implementation.
//!
//! What this implementation **reads** and **verifies**: canonical JSON (RFC 8785) over the
//! format's I-JSON subset, domain-separated hashes, the Merkle tree and its proofs, the
//! chaining of entries and manifests, Ed25519 signatures (pure and prehashed), XChaCha20-
//! Poly1305 encryption, HKDF-SHA-256 derivation — and the journal itself, **read-only**:
//! never the signing seed, never the sessions' envelope, no file written.
//!
//! The arbiter between implementations is the frozen suite (`conformity/vectors/`): this
//! crate's integration trials read it and demand byte-for-byte equality.

pub mod bench;
pub mod chain;
pub mod conformity;
pub mod journal;
pub mod json;
pub mod mcp;
pub mod merkle;
pub mod primitives;
pub mod rekor;

pub use chain::{entry_hash, manifest_hash};
pub use conformity::{conformity_run, Verdict};
pub use json::{canonical_json, parse_json, Error as JsonError, Value};
pub use primitives::{
    aead_decrypt, aead_encrypt, chacha20poly1305_decrypt, chacha20poly1305_encrypt, constant_time_eq, domain_hash,
    ed25519_publickey, ed25519_sign, ed25519_verify, ed25519ph_sign, ed25519ph_verify, hkdf_sha256, sha256, sha512,
};

/// La version du cœur · the core's version.
pub const VERSION: &str = "0.2.1";
/// La version du format lu · the format version read.
pub const FORMAT_VERSION: i64 = 2;
