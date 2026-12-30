//! La suite gelée du format 2, tenue par l'implantation Rust — octet pour octet.
//! Format 2's frozen suite, held by the Rust implementation — byte for byte.

use std::path::PathBuf;

fn vectors() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..").join("conformity").join("vectors")
}

#[test]
fn the_frozen_suite_is_held_byte_for_byte() {
    let dir = vectors();
    assert!(dir.join("crypto.json").is_file(), "the frozen suite lives at {}", dir.display());
    let verdict = triade_rs::conformity_run(&dir).expect("the suite reads");
    let failed: Vec<String> = verdict.checks.iter().filter(|c| !c.1).map(|c| format!("{}: {}", c.0, c.2)).collect();
    assert!(verdict.ok, "divergences · divergences:\n{}", failed.join("\n"));
    assert!(verdict.checks.len() >= 30, "every vector is judged: {} checks", verdict.checks.len());
}

#[test]
fn a_tampered_vector_would_fail() {
    // une copie du dossier des vecteurs, un octet changé : la suite doit le nommer
    // a copy of the vectors folder, one byte changed: the suite must name it
    let src = vectors();
    let dir = std::env::temp_dir().join(format!("triade-rs-tampered-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    for name in ["crypto.json", "jcs.json", "domain-hash.json", "merkle.json", "chain.json"] {
        std::fs::copy(src.join(name), dir.join(name)).unwrap();
    }
    let text = std::fs::read_to_string(dir.join("chain.json")).unwrap();
    let tampered = text.replacen("c5d87cefdb129086", "0000000000000000", 1);
    assert_ne!(text, tampered);
    std::fs::write(dir.join("chain.json"), tampered).unwrap();
    let verdict = triade_rs::conformity_run(&dir).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    assert!(!verdict.ok);
    assert!(verdict.checks.iter().any(|c| c.0 == "chain.entries" && !c.1));
}
