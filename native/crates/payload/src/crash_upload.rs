// SPDX-FileCopyrightText: 2026 movblock
// SPDX-License-Identifier: LGPL-3.0-or-later

use alloc::{boxed::Box, vec};
use core::{
    ffi::c_void,
    mem, ptr,
    sync::atomic::{AtomicPtr, Ordering},
};
use platform::profile::{CRASH_HANDLER_PATH, CRASH_UPLOAD_PROFILE, ImageProfile};
use windows_sys::Win32::{
    Foundation::{ERROR_BAD_EXE_FORMAT, ERROR_INVALID_DATA, ERROR_PROC_NOT_FOUND, HANDLE, HMODULE},
    Security::SECURITY_ATTRIBUTES,
    System::{
        Diagnostics::Debug::{IMAGE_NT_HEADERS64, IMAGE_NT_OPTIONAL_HDR64_MAGIC},
        Memory::PAGE_EXECUTE_READWRITE,
        SystemInformation::IMAGE_FILE_MACHINE_AMD64,
        SystemServices::{IMAGE_DOS_HEADER, IMAGE_DOS_SIGNATURE, IMAGE_NT_SIGNATURE},
        Threading::{CREATE_SUSPENDED, PROCESS_INFORMATION, STARTUPINFOW},
    },
};
use windows_sys::core::BOOL;

use crate::{formatting::log, loader, runtime};

type CreateProcess = unsafe extern "system" fn(
    *const u16,
    *mut u16,
    *const SECURITY_ATTRIBUTES,
    *const SECURITY_ATTRIBUTES,
    BOOL,
    u32,
    *const c_void,
    *const u16,
    *const STARTUPINFOW,
    *mut PROCESS_INFORMATION,
) -> BOOL;
type QueryProcess = unsafe extern "system" fn(HANDLE, u32, *mut c_void, u32, *mut u32) -> i32;
type ReadMemory =
    unsafe extern "system" fn(HANDLE, *const c_void, *mut c_void, usize, *mut usize) -> BOOL;
type WriteMemory =
    unsafe extern "system" fn(HANDLE, *const c_void, *const c_void, usize, *mut usize) -> BOOL;
type ProtectMemory = unsafe extern "system" fn(HANDLE, *const c_void, usize, u32, *mut u32) -> BOOL;
type TerminateProcess = unsafe extern "system" fn(HANDLE, u32) -> BOOL;
type CompareString = unsafe extern "system" fn(*const u16, i32, *const u16, i32, BOOL) -> i32;

struct Api {
    path: Box<[u16]>,
    profile: ImageProfile,
    query: QueryProcess,
    read: ReadMemory,
    write: WriteMemory,
    protect: ProtectMemory,
    terminate: TerminateProcess,
    compare: CompareString,
}

static API: AtomicPtr<Api> = AtomicPtr::new(ptr::null_mut());
static mut CREATE_PROCESS: *mut c_void = ptr::null_mut();

unsafe fn install(module: HMODULE, path: Box<[u16]>, profile: ImageProfile) -> Result<(), u32> {
    if !API.load(Ordering::Acquire).is_null() {
        return Ok(());
    }
    let host = runtime::api();
    let kernel = unsafe { (host.get_module_handle_w)(windows_sys::w!("kernel32.dll")) };
    let native = unsafe { (host.get_module_handle_w)(windows_sys::w!("ntdll.dll")) };
    macro_rules! resolve {
        ($module:expr, $name:literal, $kind:ty) => {
            unsafe {
                mem::transmute::<unsafe extern "system" fn() -> isize, $kind>(
                    runtime::resolve($module, $name).ok_or(ERROR_PROC_NOT_FOUND)?,
                )
            }
        };
    }
    let api = Box::new(Api {
        path,
        profile,
        query: resolve!(native, c"NtQueryInformationProcess", QueryProcess),
        read: resolve!(kernel, c"ReadProcessMemory", ReadMemory),
        write: resolve!(kernel, c"WriteProcessMemory", WriteMemory),
        protect: resolve!(kernel, c"VirtualProtectEx", ProtectMemory),
        terminate: resolve!(kernel, c"TerminateProcess", TerminateProcess),
        compare: resolve!(kernel, c"CompareStringOrdinal", CompareString),
    });
    API.store(Box::into_raw(api), Ordering::Release);
    if !unsafe {
        loader::install_iat(
            module,
            c"CreateProcessW",
            create_process as *mut c_void,
            &raw mut CREATE_PROCESS,
        )
    } {
        return Err(ERROR_PROC_NOT_FOUND);
    }
    Ok(())
}

pub(crate) unsafe fn initialize(module: HMODULE, engine_path: &[u16]) -> Result<(), u32> {
    let directory = engine_path
        .iter()
        .rposition(|&unit| unit == b'\\' as u16 || unit == b'/' as u16)
        .unwrap();
    let mut path = engine_path[..=directory].to_vec();
    path.extend(CRASH_HANDLER_PATH.encode_utf16().map(|unit| {
        if unit == b'/' as u16 {
            b'\\' as u16
        } else {
            unit
        }
    }));
    path.push(0);
    unsafe { install(module, path.into_boxed_slice(), CRASH_UPLOAD_PROFILE) }
}

unsafe fn read_value<T>(api: &Api, process: HANDLE, address: usize) -> Result<T, u32> {
    let mut value = mem::MaybeUninit::<T>::uninit();
    if unsafe {
        (api.read)(
            process,
            address as *const c_void,
            value.as_mut_ptr().cast(),
            size_of::<T>(),
            ptr::null_mut(),
        )
    } == 0
    {
        return Err(unsafe { (runtime::api().get_last_error)() });
    }
    Ok(unsafe { value.assume_init() })
}

unsafe fn patch_child(api: &Api, process: HANDLE) -> Result<(), u32> {
    // ProcessBasicInformation supplies the PEB; ImageBaseAddress is its x64 +0x10 field.
    let mut basic = [0usize; 6];
    let status = unsafe {
        (api.query)(
            process,
            0,
            basic.as_mut_ptr().cast(),
            size_of_val(&basic) as u32,
            ptr::null_mut(),
        )
    };
    if status < 0 {
        return Err(status as u32);
    }
    let base = unsafe { read_value::<usize>(api, process, basic[1] + 0x10)? };
    let dos = unsafe { read_value::<IMAGE_DOS_HEADER>(api, process, base)? };
    if dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew < 0 {
        return Err(ERROR_BAD_EXE_FORMAT);
    }
    let nt =
        unsafe { read_value::<IMAGE_NT_HEADERS64>(api, process, base + dos.e_lfanew as usize)? };
    if nt.Signature != IMAGE_NT_SIGNATURE
        || nt.FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64
        || nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC
        || nt.FileHeader.TimeDateStamp != api.profile.time_date_stamp
        || nt.OptionalHeader.SizeOfImage != api.profile.image_size
    {
        return Err(ERROR_BAD_EXE_FORMAT);
    }
    for patch in api.profile.patches {
        let mut actual = vec![0; patch.expected.len()];
        if unsafe {
            (api.read)(
                process,
                (base + patch.rva) as *const c_void,
                actual.as_mut_ptr().cast(),
                actual.len(),
                ptr::null_mut(),
            )
        } == 0
        {
            return Err(unsafe { (runtime::api().get_last_error)() });
        }
        if actual != patch.expected {
            return Err(ERROR_INVALID_DATA);
        }
    }
    let host = runtime::api();
    for patch in api.profile.patches {
        let address = (base + patch.rva) as *const c_void;
        let mut previous = 0;
        if unsafe {
            (api.protect)(
                process,
                address,
                patch.replacement.len(),
                PAGE_EXECUTE_READWRITE,
                &mut previous,
            )
        } == 0
        {
            return Err(unsafe { (host.get_last_error)() });
        }
        let wrote = unsafe {
            (api.write)(
                process,
                address,
                patch.replacement.as_ptr().cast(),
                patch.replacement.len(),
                ptr::null_mut(),
            )
        };
        let error = unsafe { (host.get_last_error)() };
        let mut ignored = 0;
        let restored = unsafe {
            (api.protect)(
                process,
                address,
                patch.replacement.len(),
                previous,
                &mut ignored,
            )
        };
        if wrote == 0 {
            return Err(error);
        }
        if restored == 0
            || unsafe { (host.flush_instruction_cache)(process, address, patch.replacement.len()) }
                == 0
        {
            return Err(unsafe { (host.get_last_error)() });
        }
    }
    Ok(())
}

unsafe extern "system" fn create_process(
    application: *const u16,
    command: *mut u16,
    process_attributes: *const SECURITY_ATTRIBUTES,
    thread_attributes: *const SECURITY_ATTRIBUTES,
    inherit: BOOL,
    flags: u32,
    environment: *const c_void,
    directory: *const u16,
    startup: *const STARTUPINFOW,
    information: *mut PROCESS_INFORMATION,
) -> BOOL {
    unsafe {
        let api = &*API.load(Ordering::Acquire);
        let original: CreateProcess = mem::transmute(CREATE_PROCESS);
        let selected =
            !application.is_null() && (api.compare)(application, -1, api.path.as_ptr(), -1, 1) == 2;
        let result = original(
            application,
            command,
            process_attributes,
            thread_attributes,
            inherit,
            if selected {
                flags | CREATE_SUSPENDED
            } else {
                flags
            },
            environment,
            directory,
            startup,
            information,
        );
        let host = runtime::api();
        let last_error = (host.get_last_error)();
        if selected && result != 0 {
            let process = &*information;
            let patched = patch_child(api, process.hProcess).and_then(|()| {
                if flags & CREATE_SUSPENDED == 0
                    && (host.resume_thread)(process.hThread) == u32::MAX
                {
                    Err((host.get_last_error)())
                } else {
                    Ok(())
                }
            });
            if let Err(error) = patched {
                log(format_args!("crash upload patch failed error={error:#x}"));
                (api.terminate)(process.hProcess, error);
                runtime::fatal();
            }
            log(format_args!(
                "crash uploads disabled in pid {}",
                process.dwProcessId
            ));
        }
        (host.set_last_error)(last_error);
        result
    }
}

#[cfg(feature = "fixture-api")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn FixtureInstallCrashUpload(
    module: HMODULE,
    path: *const u16,
    length: usize,
    timestamp: u32,
    image_size: u32,
    rva: usize,
    expected: *const u8,
    replacement: *const u8,
    bytes: usize,
) -> u32 {
    let patches = Box::leak(Box::new([platform::profile::ImagePatch {
        rva,
        expected: Box::leak(
            unsafe { core::slice::from_raw_parts(expected, bytes) }
                .to_vec()
                .into_boxed_slice(),
        ),
        replacement: Box::leak(
            unsafe { core::slice::from_raw_parts(replacement, bytes) }
                .to_vec()
                .into_boxed_slice(),
        ),
    }]));
    let mut target = unsafe { core::slice::from_raw_parts(path, length) }.to_vec();
    target.push(0);
    unsafe {
        install(
            module,
            target.into_boxed_slice(),
            ImageProfile {
                time_date_stamp: timestamp,
                image_size,
                patches,
            },
        )
    }
    .err()
    .unwrap_or(0)
}
