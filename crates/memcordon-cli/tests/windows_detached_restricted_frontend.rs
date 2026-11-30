#![cfg(all(windows, feature = "test-fixtures"))]

use std::process::{Command, Stdio};
use std::time::Duration;

#[test]
fn detached_restricted_frontend_starts_and_reports_its_actual_token() {
    let fixture = env!("CARGO_BIN_EXE_memcordon-test-fixture");
    let mut command = Command::new(fixture);
    command.stdin(Stdio::null()).args([
        "consumer-readiness-windows",
        "detached-restricted-frontend",
        fixture,
        "consumer-readiness-windows",
        "token-snapshot",
    ]);

    let output = memcordon_testkit::run_with_deadline_output_limit(
        &mut command,
        Duration::from_secs(10),
        64 * 1024,
    )
    .unwrap();
    assert!(
        output.status.success() && output.stderr.is_empty(),
        "status={}, stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    let token: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(token["restricted"], true);
    // Binary form of the Restricted Code SID (S-1-5-12).
    assert_eq!(
        token["restricting_sids"],
        serde_json::json!([[1, 1, 0, 0, 0, 0, 0, 5, 12, 0, 0, 0]])
    );
}
