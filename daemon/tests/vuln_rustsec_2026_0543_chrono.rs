//! Reproduces CRYPTFS-2 / RUSTSEC-2026-0543: `chrono` is an unmaintained
//! dependency of the keyd daemon. There is no fixed version to upgrade to —
//! the advisory applies to the crate itself, not a specific version range —
//! so the only way to clear it is to stop depending on `chrono` (or to
//! record the advisory as not-affected, in which case this test should be
//! removed/ignored along with that decision).

use std::path::Path;

#[test]
fn chrono_unmaintained_dependency_is_not_present() {
    let lock_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.lock");
    let lock = std::fs::read_to_string(&lock_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", lock_path.display()));

    assert!(
        !lock.contains("name = \"chrono\""),
        "RUSTSEC-2026-0543: `chrono` is unmaintained and must not be a dependency \
         (found in {}); replace it with a maintained alternative",
        lock_path.display()
    );
}
