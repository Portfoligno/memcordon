#![cfg(all(windows, feature = "test-fixtures"))]

use std::os::windows::ffi::OsStringExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

#[path = "../src/bin/consumer_readiness_windows/fixture_environment.rs"]
mod fixture_environment;

#[test]
fn detached_restricted_frontend_opens_its_private_desktop_with_the_actual_token() {
    let fixture = env!("CARGO_BIN_EXE_memcordon-test-fixture");
    let ordinary =
        snapshot(fixture_command(fixture).args(["consumer-readiness-windows", "token-snapshot"]));
    let mut command = detached_command(fixture);
    command.args(["consumer-readiness-windows", "owner-probe-desktop-snapshot"]);

    let probe = snapshot(&mut command);
    let token = &probe["token"];
    assert_eq!(ordinary["restricted"], false);
    assert_eq!(token["restricted"], true);
    assert_eq!(token["user_sid"], ordinary["user_sid"]);
    // Binary form of the Restricted Code SID (S-1-5-12).
    assert_eq!(
        token["restricting_sids"],
        serde_json::json!([[1, 1, 0, 0, 0, 0, 0, 5, 12, 0, 0, 0]])
    );
    let station = probe["station"].as_str().unwrap();
    let nonce = station.strip_prefix("MemCordonOwnerProbe-").unwrap();
    assert_eq!(nonce.len(), 32);
    assert!(nonce.bytes().all(|byte| byte.is_ascii_hexdigit()));
    assert_eq!(probe["desktop"], "Probe");
    assert_eq!(probe["station_visible"], false);
    assert_eq!(probe["console_code_page"], 0);
}

#[test]
fn detached_restricted_frontend_preserves_child_exit_status_and_diagnostic() {
    let mut command = detached_command(env!("CARGO_BIN_EXE_memcordon-test-fixture"));
    let output = run(command.args(["exit", "--code", "37"]));
    assert_eq!(output.status.code(), Some(37));
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8(output.stderr).unwrap();
    let (pid, fields) = stderr
        .strip_prefix("native-frontend phase=inner-child-exited child-pid=")
        .and_then(|line| line.split_once(' '))
        .unwrap_or_else(|| panic!("unexpected child status stream {stderr:?}"));
    assert!(pid.parse::<u32>().unwrap() > 0);
    assert_eq!(
        fields.trim_end_matches(['\r', '\n']),
        "exit-code=37 exit-code-hex=0x00000025 restricted=true system-environment=false detached-owner-probe=true"
    );
    assert_eq!(stderr.lines().count(), 1);
}

fn fixture_command(fixture: &str) -> Command {
    let mut command = Command::new(fixture);
    command
        .current_dir(Path::new(fixture).parent().unwrap())
        .env_clear()
        .stdin(Stdio::null());
    for entry in fixture_environment::entries().unwrap() {
        if entry.name.first() != Some(&u16::from(b'=')) {
            command.env(
                std::ffi::OsString::from_wide(&entry.name),
                std::ffi::OsString::from_wide(&entry.value),
            );
        }
    }
    command
}

fn detached_command(fixture: &str) -> Command {
    let mut command = fixture_command(fixture);
    command.args([
        "consumer-readiness-windows",
        "detached-restricted-frontend",
        fixture,
    ]);
    command
}

fn snapshot(command: &mut Command) -> serde_json::Value {
    let output = run(command);
    assert!(
        output.status.success() && output.stderr.is_empty(),
        "status={}, stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

fn run(command: &mut Command) -> memcordon_testkit::ObservedOutput {
    memcordon_testkit::run_with_deadline_output_limit(command, Duration::from_secs(10), 64 * 1024)
        .unwrap()
}
