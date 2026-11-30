#![cfg(all(windows, feature = "test-fixtures"))]

use std::process::{Command, Stdio};
use std::time::Duration;

#[test]
fn detached_restricted_frontend_starts_and_reports_its_actual_token() {
    let fixture = env!("CARGO_BIN_EXE_memcordon-test-fixture");
    let mut ordinary = Command::new(fixture);
    ordinary
        .stdin(Stdio::null())
        .args(["consumer-readiness-windows", "token-snapshot"]);
    let ordinary = token_snapshot(&mut ordinary);

    let mut command = Command::new(fixture);
    command.stdin(Stdio::null()).args([
        "consumer-readiness-windows",
        "detached-restricted-frontend",
        fixture,
        "consumer-readiness-windows",
        "token-snapshot",
    ]);

    let token = token_snapshot(&mut command);
    assert_eq!(ordinary["restricted"], false);
    assert_eq!(token["restricted"], true);
    assert_eq!(token["user_sid"], ordinary["user_sid"]);
    // Binary form of the Restricted Code SID (S-1-5-12).
    assert_eq!(
        token["restricting_sids"],
        serde_json::json!([[1, 1, 0, 0, 0, 0, 0, 5, 12, 0, 0, 0]])
    );
}

fn token_snapshot(command: &mut Command) -> serde_json::Value {
    let output = memcordon_testkit::run_with_deadline_output_limit(
        command,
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
    serde_json::from_slice(&output.stdout).unwrap()
}
