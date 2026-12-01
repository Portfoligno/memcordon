//! Private USER objects for the detached restricted owner probe.
use std::{io, mem::size_of, ptr};

use windows_sys::Win32::{
    Foundation::{HANDLE, LocalFree},
    Security::{
        ACL, Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW,
        Cryptography::ProcessPrng, GetSecurityDescriptorDacl, InitializeSecurityDescriptor,
        SE_DACL_PROTECTED, SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR, SetSecurityDescriptorControl,
        SetSecurityDescriptorDacl,
    },
    System::StationsAndDesktops::HDESK,
};

use super::console_calibration_desktop::user_api;

// Full access for the named CreateProcessAsUserW connection, scoped to fresh
// noninteractive objects. Restricted Code satisfies the restricting SID pass.
const STATION_ACCESS: u32 = 0x000f_016f;
const DESKTOP_ACCESS: u32 = 0x000f_01ff;
const DESKTOP_NAME: &str = "Probe";
const CWF_CREATE_ONLY: u32 = 1;

struct LocalDescriptor(*mut core::ffi::c_void);

impl Drop for LocalDescriptor {
    fn drop(&mut self) {
        // SAFETY: the SDDL converter allocated this block with LocalAlloc.
        unsafe { LocalFree(self.0) };
    }
}

fn with_security<T>(
    sid: &str,
    access: u32,
    create: impl FnOnce(&SECURITY_ATTRIBUTES) -> io::Result<T>,
) -> io::Result<T> {
    // The caller and RC cover the target token's two access passes. Give
    // LocalSystem its own grant for subsystem opens under a system token,
    // using the same private USER-object masks as the target desktop policy.
    let sddl: Vec<_> =
        format!("D:P(A;;{access:#x};;;{sid})(A;;{access:#x};;;RC)(A;;{access:#x};;;SY)")
            .encode_utf16()
            .chain(Some(0))
            .collect();
    let mut source = LocalDescriptor(ptr::null_mut());
    // SAFETY: NUL-terminated SDDL and writable allocation output.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            1,
            &mut source.0,
            ptr::null_mut(),
        )
    } == 0
    {
        return Err(super::native::frontend_os_error(
            "owner probe USER object SDDL",
        ));
    }
    let mut acl: *mut ACL = ptr::null_mut();
    let mut present = 0;
    let mut defaulted = 0;
    let mut descriptor = SECURITY_DESCRIPTOR::default();
    let absolute = (&raw mut descriptor).cast();
    // SAFETY: the absolute descriptor borrows the checked non-null DACL until
    // the synchronous object creation returns. Windows supplies owner/group.
    if unsafe {
        GetSecurityDescriptorDacl(source.0, &mut present, &mut acl, &mut defaulted) == 0
            || present == 0
            || acl.is_null()
            || InitializeSecurityDescriptor(absolute, 1) == 0
            || SetSecurityDescriptorDacl(absolute, 1, acl, 0) == 0
            || SetSecurityDescriptorControl(absolute, SE_DACL_PROTECTED, SE_DACL_PROTECTED) == 0
    } {
        return Err(super::native::frontend_os_error(
            "owner probe USER object descriptor",
        ));
    }
    create(&SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: absolute,
        bInheritHandle: 0,
    })
}

pub(super) struct Desktop {
    station: HANDLE,
    desktop: HDESK,
    pub(super) startup_name: Vec<u16>,
}

impl Desktop {
    pub(super) fn create(token: HANDLE) -> io::Result<Self> {
        use super::native::frontend_os_error;

        let caller =
            memcordon_windows_launch_core::query_token_envelope(token).map_err(io::Error::other)?;
        let mut nonce = [0_u8; 16];
        // SAFETY: the system RNG writes only the fixed output buffer.
        if unsafe { ProcessPrng(nonce.as_mut_ptr(), nonce.len()) } == 0 {
            return Err(io::Error::other("native runtime nonce generation failed"));
        }
        let station_name = format!("MemCordonOwnerProbe-{:032x}", u128::from_be_bytes(nonce));
        let station_wide: Vec<_> = station_name.encode_utf16().chain(Some(0)).collect();
        user_api::load().map_err(io::Error::other)?;
        // SAFETY: borrowed station belongs to this dedicated fixture process.
        let original_station = unsafe { user_api::get_process_window_station() };
        if original_station.is_null() {
            return Err(frontend_os_error("owner probe GetProcessWindowStation"));
        }
        let station = with_security(&caller.user_sid, STATION_ACCESS, |attributes| {
            // SAFETY: fresh name, live absolute descriptor and no handle inheritance.
            let station = unsafe {
                user_api::create_window_station_w(
                    station_wide.as_ptr(),
                    CWF_CREATE_ONLY,
                    STATION_ACCESS,
                    attributes,
                )
            };
            if station.is_null() {
                return Err(frontend_os_error("owner probe CreateWindowStationW"));
            }
            Ok(station)
        })?;
        let mut result = Self {
            station,
            desktop: ptr::null_mut(),
            startup_name: format!("{station_name}\\{DESKTOP_NAME}")
                .encode_utf16()
                .chain(Some(0))
                .collect(),
        };
        // SAFETY: held station in the same session. This launcher is dedicated
        // to the probe. Restore its original association before child creation.
        if unsafe { user_api::set_process_window_station(station) } == 0 {
            return Err(frontend_os_error("owner probe SetProcessWindowStation"));
        }
        // CreateDesktopW may bind its calling thread to the new desktop. Use a
        // short-lived thread so that binding ends before restoring the station.
        let desktop = std::thread::Builder::new()
            .spawn(move || {
                let name: Vec<_> = DESKTOP_NAME.encode_utf16().chain(Some(0)).collect();
                with_security(&caller.user_sid, DESKTOP_ACCESS, |attributes| {
                    // SAFETY: this thread creates on the assigned private station.
                    let desktop = unsafe {
                        user_api::create_desktop_w(
                            name.as_ptr(),
                            ptr::null(),
                            ptr::null_mut(),
                            0,
                            DESKTOP_ACCESS,
                            attributes,
                        )
                    };
                    if desktop.is_null() {
                        return Err(frontend_os_error("owner probe CreateDesktopW"));
                    }
                    Ok(desktop as usize)
                })
            })
            .and_then(|thread| {
                thread
                    .join()
                    .map_err(|_| io::Error::other("owner probe desktop creator panicked"))?
            });
        if let Ok(desktop) = &desktop {
            result.desktop = *desktop as HDESK;
        }
        // SAFETY: the original borrowed station is still live and the desktop
        // creator thread has exited, including on creation failure.
        if unsafe { user_api::set_process_window_station(original_station) } == 0 {
            return Err(frontend_os_error(
                "owner probe restore process window station",
            ));
        }
        desktop?;
        Ok(result)
    }
}

impl Drop for Desktop {
    fn drop(&mut self) {
        // SAFETY: release the owned desktop before the station. Neither handle
        // was inherited, and this owner outlives the held child.
        unsafe {
            if !self.desktop.is_null() {
                user_api::close_desktop(self.desktop);
            }
            user_api::close_window_station(self.station);
        }
    }
}

/// Read the actual child binding and exercise both opens under its own token.
pub(super) fn snapshot() -> io::Result<Vec<u8>> {
    use super::native::frontend_os_error;
    use windows_sys::Win32::System::{
        Console::GetConsoleCP,
        StationsAndDesktops::{UOI_FLAGS, UOI_NAME, USEROBJECTFLAGS},
        Threading::GetCurrentThreadId,
    };

    fn name(object: HANDLE) -> io::Result<Vec<u16>> {
        let mut name = [0u16; 128];
        let mut needed = 0;
        // SAFETY: held or borrowed USER object and bounded output buffer.
        if unsafe {
            user_api::get_user_object_information_w(
                object,
                UOI_NAME,
                name.as_mut_ptr().cast(),
                size_of::<[u16; 128]>() as u32,
                &mut needed,
            )
        } == 0
        {
            return Err(frontend_os_error("owner probe read USER object name"));
        }
        let end = name
            .iter()
            .position(|unit| *unit == 0)
            .ok_or_else(|| io::Error::other("owner probe USER object name was unterminated"))?;
        Ok(name[..=end].to_vec())
    }

    user_api::load().map_err(io::Error::other)?;
    // SAFETY: these are borrowed binding handles for this process and thread.
    let station = unsafe { user_api::get_process_window_station() };
    let desktop = unsafe { user_api::get_thread_desktop(GetCurrentThreadId()) };
    let station_name = name(station)?;
    let desktop_name = name(desktop)?;
    let mut flags = USEROBJECTFLAGS::default();
    let mut needed = 0;
    // SAFETY: the live station is queried into a fixed-size flags structure.
    if unsafe {
        user_api::get_user_object_information_w(
            station,
            UOI_FLAGS,
            (&raw mut flags).cast(),
            size_of::<USEROBJECTFLAGS>() as u32,
            &mut needed,
        )
    } == 0
    {
        return Err(frontend_os_error("owner probe read station flags"));
    }
    // SAFETY: the observed names are NUL-terminated. This requests fresh,
    // non-inheritable handles, so their grants reflect the child's actual token.
    let station =
        unsafe { user_api::open_window_station_w(station_name.as_ptr(), 0, STATION_ACCESS) };
    if station.is_null() {
        return Err(frontend_os_error("owner probe reopen station"));
    }
    let mut opened = Desktop {
        station,
        desktop: ptr::null_mut(),
        startup_name: Vec::new(),
    };
    opened.desktop =
        unsafe { user_api::open_desktop_w(desktop_name.as_ptr(), 0, 0, DESKTOP_ACCESS) };
    if opened.desktop.is_null() {
        return Err(frontend_os_error("owner probe reopen desktop"));
    }
    let token: serde_json::Value = serde_json::from_slice(&super::native::token_observation()?)?;
    serde_json::to_vec(&serde_json::json!({
        "station": String::from_utf16_lossy(&station_name[..station_name.len() - 1]),
        "desktop": String::from_utf16_lossy(&desktop_name[..desktop_name.len() - 1]),
        "station_visible": flags.dwFlags & 1 != 0,
        // SAFETY: GetConsoleCP reads the calling process's console, if any.
        "console_code_page": unsafe { GetConsoleCP() },
        "system_drive": std::env::var("SystemDrive").ok(),
        "system_root": std::env::var("SystemRoot").ok(),
        "windir": std::env::var("windir").ok(),
        "path_present": std::env::var_os("PATH").is_some(),
        "temp_present": std::env::var_os("TEMP").is_some(),
        "token": token,
    }))
    .map_err(io::Error::other)
}
