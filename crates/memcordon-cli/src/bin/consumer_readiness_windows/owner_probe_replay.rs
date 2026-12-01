//! Postmortem startup trace for the detached owner probe.

use std::ffi::c_void;
use std::fmt::Write as _;
use std::io::{self, Write as _};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr;
use std::time::{Duration, Instant};

use windows_sys::Win32::{
    Foundation::{
        DBG_CONTINUE, DBG_EXCEPTION_NOT_HANDLED, ERROR_SEM_TIMEOUT, ERROR_TIMEOUT,
        EXCEPTION_BREAKPOINT, HANDLE, INVALID_HANDLE_VALUE, WAIT_FAILED, WAIT_OBJECT_0,
        WAIT_TIMEOUT,
    },
    System::{
        Diagnostics::Debug::{
            CREATE_PROCESS_DEBUG_EVENT, CREATE_THREAD_DEBUG_EVENT, ContinueDebugEvent, DEBUG_EVENT,
            DebugActiveProcessStop, EXCEPTION_DEBUG_EVENT, EXIT_PROCESS_DEBUG_EVENT,
            EXIT_THREAD_DEBUG_EVENT, LOAD_DLL_DEBUG_EVENT, OUTPUT_DEBUG_STRING_EVENT,
            OUTPUT_DEBUG_STRING_INFO, RIP_EVENT, ReadProcessMemory, UNLOAD_DLL_DEBUG_EVENT,
            WaitForDebugEventEx,
        },
        ProcessStatus::K32GetMappedFileNameW,
        Threading::{
            DEBUG_ONLY_THIS_PROCESS, DETACHED_PROCESS, GetExitCodeProcess, PROCESS_INFORMATION,
            ResumeThread, STARTUPINFOEXW, TerminateProcess, WaitForSingleObject,
        },
    },
};

const EVENT_LIMIT: usize = 256;
const TRACE_LIMIT: Duration = Duration::from_secs(5);
const ABLATION_LIMIT_MS: u32 = 1_000;
const CLEANUP_LIMIT_MS: u32 = 1_000;

#[derive(Clone, Copy)]
struct Launch<'a> {
    image: &'a [u16],
    token: &'a OwnedHandle,
    environment: Option<&'a [u16]>,
    startup: &'a STARTUPINFOEXW,
    flags: u32,
}

// SAFETY: the caller keeps the startup pointers and referenced process-wide
// handles live and immutable through the scoped worker. The worker uses them
// only for the synchronous native create call.
unsafe impl Send for Launch<'_> {}

/// The caller keeps every buffer and handle reachable through startup live
/// and unchanged until this synchronous replay returns.
pub(super) unsafe fn replay(
    path: &Path,
    image: &[u16],
    token: &OwnedHandle,
    environment: Option<&[u16]>,
    startup: &STARTUPINFOEXW,
    flags: u32,
) {
    let mut trace = String::from(
        "native-frontend owner-probe-replay scope=debugged-startup-only original-exit=0xc0000142 \
         debugger-may-change-startup=true dll-initialization-attribution=limited \
         inert-argv=\"exit --code 0\"\n",
    );
    // The staged gate invokes itself. Only that fixture has the inert exit
    // command, which keeps a successful replay from issuing an owner request.
    if !std::env::current_exe().is_ok_and(|current| {
        current == path
            || matches!(
                (std::fs::canonicalize(&current), std::fs::canonicalize(path)),
                (Ok(current), Ok(requested)) if current == requested
            )
    }) {
        trace.push_str("native-frontend owner-probe-replay stop=image-is-not-running-fixture\n");
    } else {
        let cutoff = Instant::now() + TRACE_LIMIT;
        let launch = Launch {
            image,
            token,
            environment,
            startup,
            flags,
        };
        // The dedicated creator is also the debugger. Exiting it retains the
        // system's default kill-on-debugger-thread-exit fallback.
        let result = std::thread::scope(|scope| {
            std::thread::Builder::new()
                .spawn_scoped(scope, move || launch.trace(cutoff))
                .and_then(|worker| {
                    worker
                        .join()
                        .map_err(|_| io::Error::other("debug worker panicked"))
                })
        });
        let retired = match result {
            Ok((events, process)) => {
                trace.push_str(&events);
                if let Some(process) = process {
                    // SAFETY: this is the creation handle retained across
                    // debugger thread exit.
                    let wait = unsafe {
                        WaitForSingleObject(process.as_raw_handle(), remaining_ms(cutoff))
                    };
                    let retired = wait == WAIT_OBJECT_0
                        || (wait == WAIT_TIMEOUT && retire(&process, &mut trace, ""));
                    let _ = writeln!(
                        trace,
                        "native-frontend owner-probe-replay retirement-observed={retired}"
                    );
                    retired
                } else {
                    true
                }
            }
            Err(error) => {
                let _ = writeln!(
                    trace,
                    "native-frontend owner-probe-replay worker-error={error:?}"
                );
                false
            }
        };
        launch.compare(retired, &mut trace);
    }
    let _ = io::stderr().lock().write_all(trace.as_bytes());
}

impl Launch<'_> {
    fn create(self) -> io::Result<(PROCESS_INFORMATION, OwnedHandle, OwnedHandle)> {
        let mut argv = vec![self.image[..self.image.len() - 1].to_vec()];
        argv.extend(["exit", "--code", "0"].map(|arg| arg.encode_utf16().collect()));
        let mut command = memcordon_core::encode_windows_command_line(&argv);
        command.push(0);
        let mut child = PROCESS_INFORMATION::default();
        // SAFETY: these are the original live launch inputs and a fresh writable
        // argv. All borrowed resources outlive the synchronous create call.
        if unsafe {
            memcordon_windows_launch_core::create_process_as_user_native(
                self.token.as_raw_handle(),
                self.image.as_ptr(),
                command.as_mut_ptr(),
                ptr::null(),
                ptr::null(),
                1,
                self.flags,
                self.environment
                    .map_or(ptr::null(), |block| block.as_ptr().cast()),
                ptr::null(),
                &self.startup.StartupInfo,
                &mut child,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: creation returned independently owned handles. Debug-event
        // process/thread handles are managed by the debugging APIs.
        let (process, thread) = unsafe {
            (
                OwnedHandle::from_raw_handle(child.hProcess),
                OwnedHandle::from_raw_handle(child.hThread),
            )
        };
        Ok((child, process, thread))
    }

    fn trace(self, cutoff: Instant) -> (String, Option<OwnedHandle>) {
        let mut trace = String::new();
        if Instant::now() >= cutoff {
            trace.push_str("native-frontend owner-probe-replay stop=timeout-before-create\n");
            return (trace, None);
        }
        let (child, process, thread) = match (Self {
            flags: self.flags | DEBUG_ONLY_THIS_PROCESS,
            ..self
        })
        .create()
        {
            Ok(child) => child,
            Err(error) => {
                let _ = writeln!(
                    trace,
                    "native-frontend owner-probe-replay create-error={error:?}"
                );
                return (trace, None);
            }
        };
        let result = collect(&child, &process, &thread, cutoff, &mut trace);
        let _ = writeln!(trace, "native-frontend owner-probe-replay stop={result:?}");
        if !matches!(result, Ok("exit")) {
            // SAFETY: terminate through the exact held process object. Only
            // detach after termination was requested successfully. Thread
            // exit handles any debug association that could not be detached.
            if unsafe { TerminateProcess(process.as_raw_handle(), 126) } == 0 {
                let error = io::Error::last_os_error();
                let _ = writeln!(
                    trace,
                    "native-frontend owner-probe-replay terminate-error={error:?}"
                );
            } else if unsafe { DebugActiveProcessStop(child.dwProcessId) } == 0 {
                let error = io::Error::last_os_error();
                let _ = writeln!(
                    trace,
                    "native-frontend owner-probe-replay detach-error={error:?}"
                );
            }
        }
        (trace, Some(process))
    }

    fn compare(self, mut retired: bool, trace: &mut String) {
        let mut startup = *self.startup;
        startup.StartupInfo.lpDesktop = ptr::null_mut();
        for (name, launch) in [
            (
                "no-detached-desktop",
                Launch {
                    startup: &startup,
                    ..self
                },
            ),
            (
                "no-detached-process",
                Launch {
                    flags: self.flags & !DETACHED_PROCESS,
                    ..self
                },
            ),
        ] {
            let prefix = format!(" ablation={name}");
            if !retired {
                let _ = writeln!(
                    trace,
                    "native-frontend owner-probe-replay{prefix} status=skipped reason=prior-retirement-unconfirmed"
                );
            } else {
                retired = launch.run_comparison(&prefix, trace);
            }
        }
        let prefix = " ablation=fixture-environment";
        if !retired {
            let _ = writeln!(
                trace,
                "native-frontend owner-probe-replay{prefix} status=skipped reason=prior-retirement-unconfirmed"
            );
            return;
        }
        let block = super::super::fixture_environment::entries().and_then(|entries| {
            memcordon_core::encode_windows_environment_block(&entries).map_err(io::Error::other)
        });
        match block {
            Ok(block) => {
                Launch {
                    environment: Some(&block),
                    ..self
                }
                .run_comparison(prefix, trace);
            }
            Err(error) => {
                let _ = writeln!(
                    trace,
                    "native-frontend owner-probe-replay{prefix} status=skipped reason=fixture-environment-error error={error:?}"
                );
            }
        }
    }

    fn run_comparison(self, prefix: &str, trace: &mut String) -> bool {
        let (_, process, thread) = match self.create() {
            Ok(child) => child,
            Err(error) => {
                let _ = writeln!(
                    trace,
                    "native-frontend owner-probe-replay{prefix} status=create-error error={error:?}"
                );
                return true;
            }
        };
        let result = resume(&thread).and_then(|()| {
            // SAFETY: wait and query use the exact process handle from creation.
            unsafe {
                match WaitForSingleObject(process.as_raw_handle(), ABLATION_LIMIT_MS) {
                    WAIT_OBJECT_0 => exit_code(&process).map(Some),
                    WAIT_TIMEOUT => Ok(None),
                    WAIT_FAILED => Err(super::frontend_os_error("owner probe ablation wait")),
                    wait => Err(io::Error::other(format!(
                        "unexpected process wait result {wait}"
                    ))),
                }
            }
        });
        match result {
            Ok(Some(code)) => {
                let _ = writeln!(
                    trace,
                    "native-frontend owner-probe-replay{prefix} status=exit exit-code-hex=0x{code:08x} retirement-observed=true"
                );
                return true;
            }
            Ok(None) => {
                let _ = writeln!(
                    trace,
                    "native-frontend owner-probe-replay{prefix} status=timeout"
                );
            }
            Err(error) => {
                let _ = writeln!(
                    trace,
                    "native-frontend owner-probe-replay{prefix} status=error error={error:?}"
                );
            }
        }
        let retired = retire(&process, trace, prefix);
        let _ = writeln!(
            trace,
            "native-frontend owner-probe-replay{prefix} retirement-observed={retired}"
        );
        if retired {
            match exit_code(&process) {
                Ok(code) => {
                    let _ = writeln!(
                        trace,
                        "native-frontend owner-probe-replay{prefix} cleanup-exit-code-hex=0x{code:08x}"
                    );
                }
                Err(error) => {
                    let _ = writeln!(
                        trace,
                        "native-frontend owner-probe-replay{prefix} exit-code-error={error:?}"
                    );
                }
            }
        }
        retired
    }
}

fn exit_code(process: &OwnedHandle) -> io::Result<u32> {
    let mut code = 0;
    // SAFETY: the held process has signaled and the output is writable.
    if unsafe { GetExitCodeProcess(process.as_raw_handle(), &mut code) } == 0 {
        return Err(super::frontend_os_error(
            "owner probe ablation GetExitCodeProcess",
        ));
    }
    Ok(code)
}

fn retire(process: &OwnedHandle, trace: &mut String, prefix: &str) -> bool {
    let handle = process.as_raw_handle();
    // SAFETY: the creation handle is held across termination and the wait.
    unsafe {
        if WaitForSingleObject(handle, 0) == WAIT_OBJECT_0 {
            return true;
        }
        if TerminateProcess(handle, 126) == 0 {
            let error = io::Error::last_os_error();
            if WaitForSingleObject(handle, 0) == WAIT_OBJECT_0 {
                return true;
            }
            let _ = writeln!(
                trace,
                "native-frontend owner-probe-replay{prefix} terminate-error={error:?}"
            );
        }
        WaitForSingleObject(handle, CLEANUP_LIMIT_MS) == WAIT_OBJECT_0
    }
}

fn remaining_ms(cutoff: Instant) -> u32 {
    cutoff.saturating_duration_since(Instant::now()).as_millis() as u32
}

fn resume(thread: &OwnedHandle) -> io::Result<()> {
    // SAFETY: this is the replay's explicitly suspended primary thread.
    match unsafe { ResumeThread(thread.as_raw_handle()) } {
        1 => Ok(()),
        u32::MAX => Err(super::frontend_os_error("owner probe replay ResumeThread")),
        count => Err(io::Error::other(format!(
            "unexpected replay suspend count {count}"
        ))),
    }
}

fn collect(
    child: &PROCESS_INFORMATION,
    process: &OwnedHandle,
    thread: &OwnedHandle,
    cutoff: Instant,
    trace: &mut String,
) -> io::Result<&'static str> {
    if Instant::now() >= cutoff {
        return Ok("timeout-before-resume");
    }
    resume(thread)?;
    let mut created = false;
    let mut initial_breakpoint = false;
    for index in 1..=EVENT_LIMIT {
        let wait = remaining_ms(cutoff);
        if wait == 0 {
            return Ok("timeout");
        }
        let mut event = DEBUG_EVENT::default();
        // SAFETY: this worker created the debuggee, and event is writable.
        if unsafe { WaitForDebugEventEx(&mut event, wait) } == 0 {
            let error = io::Error::last_os_error();
            return match error.raw_os_error().map(|code| code as u32) {
                Some(ERROR_SEM_TIMEOUT | ERROR_TIMEOUT) => Ok("timeout"),
                _ => Err(error),
            };
        }
        // SAFETY: each union member read here is selected by its event tag.
        let image = unsafe {
            match event.dwDebugEventCode {
                CREATE_PROCESS_DEBUG_EVENT => event.u.CreateProcessInfo.hFile,
                LOAD_DLL_DEBUG_EVENT => event.u.LoadDll.hFile,
                _ => ptr::null_mut(),
            }
        };
        if !image.is_null() && image != INVALID_HANDLE_VALUE {
            // SAFETY: the debugger owns the event's image file handle only.
            drop(unsafe { OwnedHandle::from_raw_handle(image) });
        }
        if event.dwProcessId != child.dwProcessId {
            return Ok("unexpected-process");
        }
        let thread_id = event.dwThreadId;
        let event_code = event.dwDebugEventCode;
        let _ = write!(
            trace,
            "native-frontend owner-probe-replay event={index} thread-id={thread_id} event-code={event_code} "
        );
        let mut disposition = DBG_CONTINUE;
        let mut exit = false;
        // SAFETY: union fields correspond to the native event tag. Remote
        // addresses are passed back to native query APIs, never dereferenced.
        unsafe {
            match event_code {
                CREATE_PROCESS_DEBUG_EVENT => {
                    let _ = writeln!(trace, "CREATE_PROCESS");
                    if created || event.dwThreadId != child.dwThreadId {
                        return Ok("unexpected-create");
                    }
                    created = true;
                }
                CREATE_THREAD_DEBUG_EVENT => {
                    let _ = writeln!(trace, "CREATE_THREAD");
                }
                EXIT_THREAD_DEBUG_EVENT => {
                    let code = event.u.ExitThread.dwExitCode;
                    let _ = writeln!(trace, "EXIT_THREAD code=0x{code:08x}");
                }
                LOAD_DLL_DEBUG_EVENT => {
                    let base = event.u.LoadDll.lpBaseOfDll;
                    let mut path = [0u16; 256];
                    let length = K32GetMappedFileNameW(
                        process.as_raw_handle(),
                        base,
                        path.as_mut_ptr(),
                        path.len() as u32,
                    ) as usize;
                    let path = (length != 0 && length < path.len())
                        .then(|| sanitize(&String::from_utf16_lossy(&path[..length])));
                    let _ = writeln!(trace, "LOAD_DLL base={base:p} path={path:?}");
                }
                UNLOAD_DLL_DEBUG_EVENT => {
                    let base = event.u.UnloadDll.lpBaseOfDll;
                    let _ = writeln!(trace, "UNLOAD_DLL base={base:p}");
                }
                EXCEPTION_DEBUG_EVENT => {
                    let exception = event.u.Exception;
                    let first_chance = exception.dwFirstChance != 0;
                    let code = exception.ExceptionRecord.ExceptionCode;
                    let address = exception.ExceptionRecord.ExceptionAddress;
                    let startup = created
                        && !initial_breakpoint
                        && first_chance
                        && event.dwThreadId == child.dwThreadId
                        && code == EXCEPTION_BREAKPOINT;
                    initial_breakpoint |= startup;
                    if !startup {
                        disposition = DBG_EXCEPTION_NOT_HANDLED;
                    }
                    let _ = writeln!(
                        trace,
                        "EXCEPTION code=0x{:08x} first-chance={first_chance} address={address:p} initial-breakpoint={startup}",
                        code as u32
                    );
                }
                OUTPUT_DEBUG_STRING_EVENT => {
                    let info = event.u.DebugString;
                    let message = debug_string(process.as_raw_handle(), info);
                    let _ = writeln!(
                        trace,
                        "OUTPUT_DEBUG_STRING reported-bytes={} text={message:?}",
                        info.nDebugStringLength
                    );
                }
                EXIT_PROCESS_DEBUG_EVENT => {
                    let code = event.u.ExitProcess.dwExitCode;
                    let _ = writeln!(trace, "EXIT_PROCESS code=0x{code:08x}");
                    exit = true;
                }
                RIP_EVENT => {
                    let info = event.u.RipInfo;
                    let _ = writeln!(
                        trace,
                        "RIP_EVENT error={} type={}",
                        info.dwError, info.dwType
                    );
                }
                _ => {
                    let _ = writeln!(trace, "UNKNOWN");
                }
            }
        }
        if !exit && Instant::now() >= cutoff {
            return Ok("timeout");
        }
        if !exit && index == EVENT_LIMIT {
            return Ok("event-cap");
        }
        // SAFETY: only continue the event just received for the held replay.
        if unsafe { ContinueDebugEvent(event.dwProcessId, event.dwThreadId, disposition) } == 0 {
            return Err(super::frontend_os_error(
                "owner probe replay ContinueDebugEvent",
            ));
        }
        if exit {
            return Ok("exit");
        }
    }
    Ok("event-cap")
}

fn debug_string(process: HANDLE, info: OUTPUT_DEBUG_STRING_INFO) -> Option<String> {
    let mut bytes = [0u8; 256];
    let mut length = usize::from(info.nDebugStringLength).min(bytes.len());
    if info.fUnicode != 0 {
        length -= length % 2;
    }
    if length == 0 || info.lpDebugStringData.is_null() {
        return None;
    }
    let mut read = 0;
    // SAFETY: reads at most the local buffer size from this replay's event
    // address. The invalid/partial read path retains no bytes.
    if unsafe {
        ReadProcessMemory(
            process,
            info.lpDebugStringData.cast::<c_void>(),
            bytes.as_mut_ptr().cast(),
            length,
            &mut read,
        )
    } == 0
        || read != length
    {
        return None;
    }
    let value = if info.fUnicode != 0 {
        let units: Vec<_> = bytes[..length]
            .chunks_exact(2)
            .map(|unit| u16::from_le_bytes([unit[0], unit[1]]))
            .take_while(|unit| *unit != 0)
            .collect();
        String::from_utf16_lossy(&units)
    } else {
        let end = bytes[..length]
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(length);
        String::from_utf8_lossy(&bytes[..end]).into_owned()
    };
    Some(sanitize(&value))
}

fn sanitize(text: &str) -> String {
    // Keep event records single-line and bounded even for control characters,
    // malformed text, or Unicode directional formatting.
    text.chars()
        .map(|ch| {
            if ch.is_ascii_graphic() || ch == ' ' {
                ch
            } else {
                '?'
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::sanitize;

    #[test]
    fn sanitize_replaces_newline_control_and_bidi_formatting() {
        assert_eq!(sanitize("a\nb\u{0007}c\u{202e}d e"), "a?b?c?d e");
    }
}
