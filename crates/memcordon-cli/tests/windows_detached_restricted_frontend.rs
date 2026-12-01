#![cfg(all(windows, feature = "test-fixtures"))]

use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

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
    // Exact sorted binary restricting SIDs: World (S-1-1-0) and RC (S-1-5-12).
    assert_eq!(
        token["restricting_sids"],
        serde_json::json!([
            [1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0],
            [1, 1, 0, 0, 0, 0, 0, 5, 12, 0, 0, 0]
        ])
    );
    let station = probe["station"].as_str().unwrap();
    let nonce = station.strip_prefix("MemCordonOwnerProbe-").unwrap();
    assert_eq!(nonce.len(), 32);
    assert!(nonce.bytes().all(|byte| byte.is_ascii_hexdigit()));
    assert_eq!(probe["desktop"], "Probe");
    assert_eq!(probe["station_visible"], false);
    assert_eq!(probe["console_code_page"], 0);
    let system_root = probe["system_root"].as_str().unwrap();
    let system_drive = probe["system_drive"].as_str().unwrap();
    assert_eq!(system_drive.len(), 2);
    assert!(system_drive.ends_with(':'));
    assert!(
        system_root
            .to_ascii_uppercase()
            .starts_with(&format!("{}\\", system_drive.to_ascii_uppercase()))
    );
    assert_eq!(probe["windir"], system_root);
    assert_eq!(probe["path_present"], false);
    assert_eq!(probe["temp_present"], false);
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
    let station_nonce = fields
        .trim_end_matches(['\r', '\n'])
        .strip_prefix("exit-code=37 exit-code-hex=0x00000025 restricted=true system-environment=true detached-owner-probe=true requested-desktop=MemCordonOwnerProbe-")
        .and_then(|binding| binding.strip_suffix("\\Probe"))
        .unwrap_or_else(|| panic!("unexpected child status fields {fields:?}"));
    assert_eq!(station_nonce.len(), 32);
    assert!(station_nonce.bytes().all(|byte| byte.is_ascii_hexdigit()));
    assert_eq!(stderr.lines().count(), 1);
}

fn fixture_command(fixture: &str) -> Command {
    let mut command = Command::new(fixture);
    command
        .current_dir(Path::new(fixture).parent().unwrap())
        .stdin(Stdio::null());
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
