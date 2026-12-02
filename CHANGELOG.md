# Changelog

All notable user-visible changes to MemCordon are documented here.

## Unreleased

## 0.5.8-rc.31 - 2026-12-02

### Added

- `--workload-request` describes current workload behavior. Linux receives fresh
  caller snapshots into private per-attempt roots and runs under the fixed locked
  package account; Windows retains the caller's effective token.
- Current result, capabilities and plan formats use named revision 3, with
  separate native outcome, cleanup and delivery observations.

### Changed

- Installed Windows sealed workloads start without allocating a console and
  allow up to two concurrent active attempts before refusing additional ones.

### Breaking changes

- Administrator workload contracts, registries, approved images, grant commands,
  historical report readers and policy-era upgrade paths are removed. Install
  into a clean managed location or a verified compatible current installation.

### Fixed

- Failed Linux provider setup and interrupted image workloads retain cleanup
  ownership across retries, close undeliverable standard input independently of
  output failures, and report distinct setup, return and cleanup timeouts.
- Interrupted current Linux package replacement retains the exact original
  files for recovery and refuses substituted staging or rollback objects.
- Abandoned macOS supervision helpers are retired by the native reaper.
- Windows terminal exchanges and provider responses obey fixed transport
  deadlines while retaining observed outcomes and verified delivery
  acknowledgements across rejections.
- Windows sealed command arguments containing NUL are rejected before launch.
- Windows sealed supervision avoids cancellation deadlocks, handles concurrent
  attempts cleanly, recovers cleanly after abnormal worker exits, and no longer
  misreports authority-loss kills as natural exits.

## 0.5.7-rc.19 - 2026-10-07

### Added

- `--workload-contract` accepts schema-2 Linux contracts. The optional
  `private-tcp` provider gives each attempt a private IPv4 loopback network and
  runs commands as the caller or an administrator-defined target identity on GNU
  Linux x64 and ARM64.
- Linux administrators can install approved executables for target identities
  with `memcordon-sealed-agent package policy entrypoint install`.
- `--report-format result-v1` includes workload-contract details, command
  termination and cleanup results. `plan --plan-format plan-v1` and
  `doctor --capability-format capabilities-v1` report availability and conflicts
  for the requested profile and identity; these checks remain advisory.

### Fixed

- Linux sealed-provider installation and upgrades no longer fail service startup
  by rejecting the package being installed. Failed activation can roll back to
  the previous validated installation.
- Linux workload discovery and planning allow up to 60 seconds for fresh
  provider verification, avoiding false connection timeouts when checking the
  installed binary takes longer than five seconds.
- Windows sealed failure reports correctly classify Job Object and target
  errors as launch, monitoring or cleanup failures and retain the captured
  Windows error code.
- Workload contracts reject non-loopback addresses declared as host-shared
  loopback peers and ambiguous IPv4-mapped IPv6 exact peers.
- Source builds from CRLF checkouts no longer fail embedded-policy validation
  solely because of line endings.

### Compatibility

- Default Cargo installations and native archives include only the public CLI
  executable. To build provider companions, select `--features sealed-runtime`
  on Linux, `--features private-tcp` for Linux private TCP, or
  `--features windows-sealed-runtime` on Windows, then install the provider.
- Workload-contract V2 requires the named output formats above. Incompatible
  numeric-format selections fail before a command starts. Supported historical
  execution, plan and doctor schemas remain readable.
- Linux administrators must migrate old numeric policy activation documents to
  the named local-policy formats and apply them with
  `memcordon-sealed-agent package policy apply --file activation.json`.
  Old documents are rejected.

## [0.5.6-rc.33] - 2026-09-24

### Fixed

- On macOS, launched commands continue to ignore `SIGINT`, `SIGTERM` and
  `SIGHUP` when the caller ignored them. Sending these signals to MemCordon
  still interrupts supervision.
- On macOS, interruption detected before a command is authorized to start
  prevents that authorization. Interrupted startup never triggers a restart,
  and reports retain uncertainty about whether the command started or cleanup
  finished instead of claiming success.
- Reports no longer accept a successful command result when the recorded
  execution details show that the command was never authorized to start.
- Durable macOS report writes can use the unused portion of the bounded cleanup
  reserve instead of failing after a separate shorter scheduling window.
- macOS launch, monitoring, status and cleanup receipts retain their existing
  operation deadlines instead of failing under brief scheduler delays.
- Windows supervision no longer waits for the cleanup deadline when Job Object
  accounting confirms that a short-lived workload is already empty.

### Added

- Applications embedding MemCordon on macOS can keep their own signal handlers
  and cancel runs explicitly while preserving the caller's signal settings for
  launched commands. When MemCordon manages signal handlers itself, it requires
  exclusive access and rejects overlapping sessions that also manage them.

## [0.5.5-rc.1] - 2026-09-13

### Fixed

- macOS deadlines include startup time and time spent asleep. Deadlines that
  expire during sleep are handled when the machine resumes. Cleanup has a
  separate time allowance and does not extend the command's execution budget.
- On macOS, unread diagnostic output or a stalled report destination no longer
  causes MemCordon to wait indefinitely after command supervision ends.
  Failure to deliver output or save the report returns exit code `125`.
- Attempts interrupted before a command is allowed to run no longer count as
  confirmed starts. Restarts require confirmed cleanup of the previous attempt.

### Compatibility

- Execution JSON consumers must support schema 10 (previously 9), including
  an absent target PID when no process was created, uncertainty about whether
  a command was allowed to run, and additional deadline and cleanup details.
- Plan JSON consumers must support schema 9 (previously 8), which identifies
  the macOS clock that counts system sleep and the deadline's starting point
  before startup. Ordinary doctor reports remain schema 6.
- On macOS, commands that inspect their parent PID now see the guardian process
  instead of the main MemCordon process.

## [0.5.4-rc.1] - 2026-09-13

### Added

- Added `doctor --probe-execution` to check that macOS can start a command and
  clean it up afterward.
- Failed macOS launches can now report which startup step failed, the
  operating-system error, and whether cleanup also failed.

### Fixed

- macOS commands start only after cleanup protection is ready.
- macOS deadlines now include startup and process inspection. Short deadlines
  no longer wait for a longer polling interval to elapse.
- Improved cleanup of background processes on macOS after the main command
  exits or MemCordon stops unexpectedly, including previously observed
  processes that start new sessions.
- Reduced false incomplete-cleanup reports on macOS when process inspection
  is temporarily busy.
- Strict workload reports now reject success or restart authorization when
  workload-policy cleanup is unconfirmed. Failed runs retain their original
  outcome.

### Compatibility

- `doctor --probe-execution --json` returns a separate schema-1
  `doctor-execution-probe` object containing the doctor report and execution
  result. Ordinary doctor JSON remains schema 6.
- Execution reports remain schema 9. Consumers that reject unknown JSON fields
  must handle the optional `native_startup` field in failure records.
- Rust callers constructing `Error`, `ExecutionErrorReport`, or
  `SupervisionErrorRecord` directly must initialize `native_startup` (use `None`
  when unavailable). Exhaustive matches must also handle the new
  `ReportModelError::NativeStartup` variant.

## [0.5.3-rc.4] - 2026-09-09

### Added

- Added `--sealed --workload-contract PATH` to require an administrator-approved
  workload policy before a command starts or restarts. Unsupported requirements
  are rejected before launch. Contracts do not grant additional network access.
- Added `memcordon-sealed-agent package policy inspect --json` and
  `package policy apply --file PATH` to manage workload grants. Administrators
  can let running workloads finish or stop them when changing policy.
- `doctor --json` now shows workload grants available to the caller. `plan` and
  `doctor --require sealed` accept `--workload-contract PATH` to check whether
  the provider supports a workload before running it.

### Changed

- Execution reports now show whether a workload was approved or rejected and
  which policy applied to each attempt.

### Fixed

- Windows sealed failure reports retain the original cause even when cleanup
  or recovery encounters additional errors.
- Failed Windows package removal now restores the previous installation and
  workload policy, including older installations.
- Corrected launch reports to reflect when containment and cleanup supervision
  were established for non-sealed commands.

### Breaking Changes

- Execution reports advance from schema 8 to 9, plan reports from 7 to 8, and
  doctor reports from 5 to 6. Package inspection JSON advances from schema 4
  to 5. Consumers of these JSON formats must update for the new schemas.
- Rust callers must replace `MemcordonReport::schema8` with `schema9`, create
  `Policy` through its constructors and builder methods, and update struct
  initializers and exhaustive matches for the new workload and diagnostic data.

## [0.5.2-rc.23] - 2026-09-08

### Added

- Added `--sealed` support on Windows x64 and ARM64. After provider setup,
  MemCordon contains the command and its descendants and verifies that they
  have all stopped before reporting completion. Package upgrades wait for
  retired provider Jobs and native images to become fully replaceable.
- Cargo installations and Linux and Windows release archives now include the
  matching `memcordon-sealed-agent` companion. Setting up sealed supervision
  no longer requires a source checkout or a separate provider download.
- Added provider version information and JSON output for `package inspect`
  and `package verify`, making it easier to inspect and check an installation.

### Changed

- A CLI/provider version mismatch now stops execution before the command
  starts and explains how to install the matching version.
- When backend capabilities change between preflight and execution, failure
  reports now retain the affected attempt, identify what changed, and report
  whether cleanup completed.

## [0.5.1-rc.2] - 2026-08-25

### Added

- Added credential-transition-aware Linux sealed supervision. Before
  authorization, the provider reproduces the authenticated caller's
  credentials, groups, working directory, mount context, `NoNewPrivs` value,
  capability ceiling, native arguments, environment, and streams while
  removing provider-only authority. The sealed boundary remains effective
  across permitted set-ID, file-capability, `sudo`, `setsid`, and daemonization
  transitions.

### Changed

- Split the installed Linux provider into a hardened public control
  service/socket and a root-only launcher service/socket. A packaged tmpfiles
  policy owns the runtime directory and stable package lease, and package
  verification checks the complete installed artifact identities, modes, and
  contents.
- Linux package upgrade and uninstall now check authenticated recovery state
  before stopping provider units, retain transition-safe locking, and refuse
  live or ambiguous attempts without disrupting the active provider.

### Fixed

- Preserved typed `request-validation` provider rejections in public reports,
  authenticated systemd socket-activated launcher workers, and rejected unsafe
  recursive-provider inventory without mistaking cgroup v2 control files for
  active attempts.
- Made Linux runtime ownership and the root-only package lease boot-safe,
  allowed unprivileged package verification without widening lease access, and
  retained complete failure diagnostics in certification artifacts.

### Breaking Changes

- Execution reports advance from schema 7 to 8, plan reports from schema 6 to
  7, and doctor reports from schema 4 to 5. Sealed mechanism, evidence,
  qualification, and terminal records advance to v2, and provider protocol v1
  is rejected rather than negotiated.
- Public Rust sealed-boundary evidence gains required credential-transition,
  caller-envelope, control/launcher identity, and recursive-request fields.
  `BoundarySetupPhase` also adds `RequestValidation`; external struct literals
  and exhaustive matches must be updated.

## [0.5.0-rc.4] - 2026-08-24

### Added

- Added `--sealed` and the `BoundaryRequirement::Sealed` Rust API for certified
  process supervision. Qualified Linux installations gate the target inside
  provider-owned cgroup v2, PID, mount, and cgroup namespaces, retain an
  external guardian, and prove the boundary empty, reaped, and removed before
  returning or restarting.
- Added the root-owned `memcordon-sealed-agent` Linux provider and fixed systemd
  socket. Package verification checks the installed binary and unit ownership,
  modes, and contents; upgrade and uninstall recover authenticated abandoned
  attempts and refuse live or ambiguous state.
- Added sealed capability and qualification details to `doctor`, `plan`, and
  execution reports, including requested and effective boundaries, missing
  prerequisites, native launch and retirement facts, and typed provider setup
  or target-exec failures. A sealed request never falls back and fails with
  `MCBOUNDARY-UNSUPPORTED` before target authorization when no qualified native
  provider is available.

### Changed

- Sealed restarts create a fresh native boundary for every attempt and consume
  the remaining supervision deadline. Authenticated exec failures remain
  distinct from successful child exits 126 and 127, and no result is returned
  without complete containment and helper-retirement evidence.

### Breaking Changes

- Execution reports advance from schema 5 to 7, plan reports from schema 4 to
  6, doctor reports from schema 2 to 4, and clean reports from schema 1 to 2.
  The new schemas separate requested and effective process-boundary assurance
  from memory enforcement and add provider qualification, setup-failure,
  rejection, launch, and retirement evidence. `MemcordonReport::schema5` is
  renamed to `schema7`.
- Public Rust policy, capability, supervision, error, and report models add
  required boundary and provider-evidence fields and variants. External struct
  literals and exhaustive matches must be updated.

## [0.4.1] - 2026-08-07

### Fixed

- Stopped warning about inapplicable restart conditions inferred by `--restart`
  and the implicit default `--swap 0B` on platforms without a separate swap
  policy. Explicit ineffective requests still warn.

## [0.4.0] - 2026-08-07

### Added

- Added `--command-exit-grace DURATION`, defaulting to zero, to let remaining
  workload members drain naturally after the direct command exits before
  command-mode cleanup force-cleans survivors.
- Added lowercase decimal `h` support to time budgets and every duration-valued
  policy option, with the existing upward whole-millisecond rounding.
- Added a topic index when `memcordon help` is invoked without a topic.
- Added Windows ARM64 native CI, stress, and release archive coverage.

### Changed

- Wrapper options and the optional memory and time budgets may now be
  interleaved before the command and throughout `plan`; reports retain the
  budgets' relative encounter order.
- Lifecycle help now distinguishes direct-command status, command-mode cleanup,
  workload-empty waiting, and the separate command-exit, interruption, and
  configured-limit grace periods.
- Terminal styling now honors `CLICOLOR` and `CLICOLOR_FORCE` alongside
  `NO_COLOR`, while redirected output and machine-readable JSON remain plain.

### Fixed

- Windows command completion now fails closed when Job Object membership cannot
  be queried, force-cleaning the job and reporting the cleanup error instead of
  treating the workload as empty.

### Breaking Changes

- Execution reports advance from schema-4 to schema-5 and plan JSON advances
  from schema-3 to schema-4. Both add requested and effective
  `command_exit_grace_ms`; `MemcordonReport::schema4` is renamed to `schema5`.
- The public Rust `Policy`, `RequestedPolicyReport`, and `EffectivePolicyReport`
  structs add required command-exit-grace fields, so external struct literals
  must be updated.

## [0.3.7] - 2026-08-07

### Added

- Added topic-oriented offline CLI help through `memcordon help TOPIC`, with
  concise root help and a complete `memcordon help all` reference.

### Changed

- Human-readable help, diagnostics, summaries, and utility output now use
  adaptive terminal styling. Redirected output is plain by default, `NO_COLOR`
  is respected, and machine-readable output and child streams remain unstyled.

## [0.3.4] - 2026-08-06

### Added

- Added optional `+MEMORY` and `+TIME` budgets, workload containment without
  either limit, and deadline exit status `123`.
- Added attempt- and supervision-scoped deadlines, cleanup-gated restarts,
  half-life logistic backoff with quiet-time recovery, circuit breaking, and
  bounded per-attempt history.
- Added `doctor`, `plan`, and `clean` utilities for backend inspection, policy
  resolution without launch, and stale-artifact cleanup.
- Added a Rust `Supervisor` API with typed deadline and restart policies while
  retaining `Limiter` for one-shot execution.

### Changed

- Strengthened startup containment and cleanup proofs across Linux cgroup v2,
  Windows Job Objects, and the macOS watchdog, including lossless native
  argument handling and explicit target-spawn provenance.
- Release archives now include the changelog, contract reference, and
  documentation images; published crates use package-specific READMEs.
- crates.io publication now uses per-slot short-lived OIDC credentials bound to
  the selected release artifact.

### Breaking changes

- Replaced the `run`, `probe`, `explain`, `cleanup`, `version`, and `compat`
  command forms with direct budget execution, `doctor`, `plan`, `clean`, and
  `--version`; removed forms return actionable usage diagnostics.
- Replaced execution report schema-1 with schema-4, adding requested/effective
  policy, native invocation identity, supervision summaries, attempt records,
  and typed failure provenance. Doctor JSON uses schema-2 and plan JSON uses
  schema-3.
- Changed the public policy and report models for optional memory and deadline
  budgets, and added typed supervision outcomes; consumers must update for the
  0.3 interfaces.

## [0.1.3] - 2026-08-03

### Added

- Introduced the MemCordon CLI and Rust API for running commands under
  workload-wide memory controls on Linux, macOS, and Windows.
- Added Linux cgroup v2 and Windows Job Object hard-enforcement backends, plus a
  clearly identified sampled macOS watchdog with fail-closed capability checks.
- Added `run`, `probe`, `explain`, `cleanup`, `version`, and compatibility
  commands with configurable memory, enforcement, lifetime, metric, swap,
  polling, grace-period, and reporting policies.
- Added descendant containment and cleanup, preserved child exit status, Unix
  signal handling, and stable exit codes for memory limits and wrapper failures.
- Added machine-readable capability probing and atomic, schema-versioned JSON
  reports containing backend, outcome, peak-memory, limit, duration, and cleanup
  evidence.
- Added exact decimal and binary memory-size parsing, bounded duration parsing,
  and a public `Limiter` builder API.
- Added native release archives for Linux x86-64 and ARM64, macOS x86-64 and
  ARM64, and Windows x86-64, with SHA-256 checksums.

### Known limitations

- macOS enforcement is sampled rather than hard and can overshoot or miss short
  memory bursts.
- Linux hard enforcement requires delegated cgroup v2 memory control; Windows
  setup can be restricted by an enclosing Job Object.
- MemCordon controls resource usage but is not a hostile-code security sandbox.
