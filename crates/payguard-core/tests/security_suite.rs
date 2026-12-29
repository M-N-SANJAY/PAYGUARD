//! Integration test running all 22 executable security tests (Groups A, B, and C).

use std::path::Path;

use payguard_core::run_all_security_tests;

#[test]
fn all_22_security_tests_pass() {
    let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root exists");

    let results = run_all_security_tests(workspace_root);
    assert_eq!(results.len(), 22, "expected exactly 22 security tests");

    let failures: Vec<_> = results.iter().filter(|r| !r.passed).collect();
    assert!(failures.is_empty(), "security test failures: {failures:#?}");
}
