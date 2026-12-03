// SPDX-FileCopyrightText: 2026 movblock
// SPDX-License-Identifier: LGPL-3.0-or-later

//! Removes loader-specific entries from ToolHelp enumerations.
//!
//! Process snapshots otherwise expose the still-resident launcher process, and module
//! snapshots resolve declared plugin addons during stack symbolisation. Both are absent
//! from a stock QQNT process, so the filters keep those enumerations stock-shaped.

use core::{
    ffi::{CStr, c_void},
    ptr,
    sync::atomic::{AtomicBool, AtomicPtr, Ordering},
};

use windows_sys::Win32::{
    Foundation::{ERROR_PROC_NOT_FOUND, HANDLE},
    Globalization::CP_ACP,
    System::Diagnostics::ToolHelp::{MODULEENTRY32, MODULEENTRY32W, PROCESSENTRY32W},
};

use crate::{hooks, native_addons, reentry, runtime};

const MODULE_PATH_UNITS: usize = 1024;
const LOADER_PROCESS: &[u8] = b"phantomloader";

static INSTALLED: AtomicBool = AtomicBool::new(false);
static MULTI_BYTE: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());

static PROCESS_FIRST: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());
static PROCESS_NEXT: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());
static MODULE_FIRST: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());
static MODULE_NEXT: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());
static MODULE_FIRST_W: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());
static MODULE_NEXT_W: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());

static mut PROCESS_FIRST_OWNER: u8 = 0;
static mut PROCESS_NEXT_OWNER: u8 = 0;
static mut MODULE_FIRST_OWNER: u8 = 0;
static mut MODULE_NEXT_OWNER: u8 = 0;
static mut MODULE_FIRST_W_OWNER: u8 = 0;
static mut MODULE_NEXT_W_OWNER: u8 = 0;

type ProcessFirstW = unsafe extern "system" fn(HANDLE, *mut PROCESSENTRY32W) -> i32;
type ProcessNextW = unsafe extern "system" fn(HANDLE, *mut PROCESSENTRY32W) -> i32;
type ModuleFirst = unsafe extern "system" fn(HANDLE, *mut MODULEENTRY32) -> i32;
type ModuleNext = unsafe extern "system" fn(HANDLE, *mut MODULEENTRY32) -> i32;
type ModuleFirstW = unsafe extern "system" fn(HANDLE, *mut MODULEENTRY32W) -> i32;
type ModuleNextW = unsafe extern "system" fn(HANDLE, *mut MODULEENTRY32W) -> i32;
type MultiByteToWideChar =
    unsafe extern "system" fn(u32, u32, *const u8, i32, *mut u16, i32) -> i32;

unsafe fn original<T: Copy>(slot: &AtomicPtr<c_void>) -> Option<T> {
    let address = slot.load(Ordering::Acquire);
    if address.is_null() {
        None
    } else {
        Some(unsafe { core::mem::transmute_copy(&address) })
    }
}

unsafe fn hidden_process(entry: *const PROCESSENTRY32W) -> bool {
    if entry.is_null() {
        return false;
    }
    let name = unsafe { &(*entry).szExeFile };
    let mut length = 0usize;
    while length < name.len() && name[length] != 0 {
        length += 1;
    }
    if length < LOADER_PROCESS.len() {
        return false;
    }
    (0..=length - LOADER_PROCESS.len()).any(|start| {
        LOADER_PROCESS.iter().enumerate().all(|(offset, byte)| {
            native_addons::ascii_lower(name[start + offset]) == u16::from(*byte)
        })
    })
}

unsafe fn wide_path_matches(path: *const u16, capacity: usize) -> bool {
    if path.is_null() {
        return false;
    }
    let mut length = 0usize;
    while length < capacity && unsafe { *path.add(length) } != 0 {
        length += 1;
    }
    native_addons::path_matches_units(path, length)
}

unsafe fn ansi_path_matches(path: *const i8) -> bool {
    if path.is_null() {
        return false;
    }
    let path = path.cast::<u8>();
    let Some(convert): Option<MultiByteToWideChar> = (unsafe { original(&MULTI_BYTE) }) else {
        return false;
    };
    let _suppression = reentry::Suppression::enter();
    let required = unsafe { convert(CP_ACP, 0, path, -1, ptr::null_mut(), 0) };
    if required <= 0 || required as usize > MODULE_PATH_UNITS {
        return false;
    }
    let mut wide = [0u16; MODULE_PATH_UNITS];
    let written = unsafe {
        convert(
            CP_ACP,
            0,
            path,
            -1,
            wide.as_mut_ptr(),
            MODULE_PATH_UNITS as i32,
        )
    };
    if written <= 0 {
        return false;
    }
    let length = written as usize - 1;
    native_addons::path_matches_units(wide.as_ptr(), length)
}

unsafe fn hidden_module(entry: *const MODULEENTRY32) -> bool {
    !entry.is_null() && unsafe { ansi_path_matches((*entry).szExePath.as_ptr()) }
}

unsafe fn hidden_module_w(entry: *const MODULEENTRY32W) -> bool {
    !entry.is_null() && unsafe { wide_path_matches((*entry).szExePath.as_ptr(), 260) }
}

unsafe extern "system" fn process_first(snapshot: HANDLE, entry: *mut PROCESSENTRY32W) -> i32 {
    let Some(first): Option<ProcessFirstW> = (unsafe { original(&PROCESS_FIRST) }) else {
        return 0;
    };
    let Some(next): Option<ProcessNextW> = (unsafe { original(&PROCESS_NEXT) }) else {
        return unsafe { first(snapshot, entry) };
    };
    let mut result = unsafe { first(snapshot, entry) };
    while result != 0 && unsafe { hidden_process(entry) } {
        result = unsafe { next(snapshot, entry) };
    }
    result
}

unsafe extern "system" fn process_next(snapshot: HANDLE, entry: *mut PROCESSENTRY32W) -> i32 {
    let Some(next): Option<ProcessNextW> = (unsafe { original(&PROCESS_NEXT) }) else {
        return 0;
    };
    let mut result = unsafe { next(snapshot, entry) };
    while result != 0 && unsafe { hidden_process(entry) } {
        result = unsafe { next(snapshot, entry) };
    }
    result
}

unsafe extern "system" fn module_first(snapshot: HANDLE, entry: *mut MODULEENTRY32) -> i32 {
    let Some(first): Option<ModuleFirst> = (unsafe { original(&MODULE_FIRST) }) else {
        return 0;
    };
    let Some(next): Option<ModuleNext> = (unsafe { original(&MODULE_NEXT) }) else {
        return unsafe { first(snapshot, entry) };
    };
    let mut result = unsafe { first(snapshot, entry) };
    while result != 0 && unsafe { hidden_module(entry) } {
        result = unsafe { next(snapshot, entry) };
    }
    result
}

unsafe extern "system" fn module_next(snapshot: HANDLE, entry: *mut MODULEENTRY32) -> i32 {
    let Some(next): Option<ModuleNext> = (unsafe { original(&MODULE_NEXT) }) else {
        return 0;
    };
    let mut result = unsafe { next(snapshot, entry) };
    while result != 0 && unsafe { hidden_module(entry) } {
        result = unsafe { next(snapshot, entry) };
    }
    result
}

unsafe extern "system" fn module_first_w(snapshot: HANDLE, entry: *mut MODULEENTRY32W) -> i32 {
    let Some(first): Option<ModuleFirstW> = (unsafe { original(&MODULE_FIRST_W) }) else {
        return 0;
    };
    let Some(next): Option<ModuleNextW> = (unsafe { original(&MODULE_NEXT_W) }) else {
        return unsafe { first(snapshot, entry) };
    };
    let mut result = unsafe { first(snapshot, entry) };
    while result != 0 && unsafe { hidden_module_w(entry) } {
        result = unsafe { next(snapshot, entry) };
    }
    result
}

unsafe extern "system" fn module_next_w(snapshot: HANDLE, entry: *mut MODULEENTRY32W) -> i32 {
    let Some(next): Option<ModuleNextW> = (unsafe { original(&MODULE_NEXT_W) }) else {
        return 0;
    };
    let mut result = unsafe { next(snapshot, entry) };
    while result != 0 && unsafe { hidden_module_w(entry) } {
        result = unsafe { next(snapshot, entry) };
    }
    result
}

fn resolve_kernel(name: &CStr) -> Option<unsafe extern "system" fn() -> isize> {
    let kernel = unsafe { (runtime::api().get_module_handle_w)(windows_sys::w!("kernel32.dll")) };
    if kernel.is_null() {
        return None;
    }
    unsafe { runtime::resolve(kernel, name) }
}

unsafe fn attach(
    owner: *mut u8,
    target: unsafe extern "system" fn() -> isize,
    replacement: *mut c_void,
    original: &AtomicPtr<c_void>,
) -> u32 {
    match unsafe {
        hooks::attach_slot(
            owner.cast(),
            target as *mut c_void,
            replacement,
            original.as_ptr(),
        )
    } {
        Ok(_) => 0,
        Err(error) => error,
    }
}

/// Installs the process and module ToolHelp filters. Returns 0 on success.
pub fn install() -> u32 {
    if INSTALLED.load(Ordering::Acquire) {
        return 0;
    }
    let (
        Some(process_first_fn),
        Some(process_next_fn),
        Some(module_first_fn),
        Some(module_next_fn),
        Some(module_first_w_fn),
        Some(module_next_w_fn),
        Some(convert_fn),
    ) = (
        resolve_kernel(c"Process32FirstW"),
        resolve_kernel(c"Process32NextW"),
        resolve_kernel(c"Module32First"),
        resolve_kernel(c"Module32Next"),
        resolve_kernel(c"Module32FirstW"),
        resolve_kernel(c"Module32NextW"),
        resolve_kernel(c"MultiByteToWideChar"),
    )
    else {
        return ERROR_PROC_NOT_FOUND;
    };
    MULTI_BYTE.store(convert_fn as *const () as *mut c_void, Ordering::Release);
    PROCESS_FIRST.store(
        process_first_fn as *const () as *mut c_void,
        Ordering::Release,
    );
    PROCESS_NEXT.store(
        process_next_fn as *const () as *mut c_void,
        Ordering::Release,
    );
    MODULE_FIRST.store(
        module_first_fn as *const () as *mut c_void,
        Ordering::Release,
    );
    MODULE_NEXT.store(
        module_next_fn as *const () as *mut c_void,
        Ordering::Release,
    );
    MODULE_FIRST_W.store(
        module_first_w_fn as *const () as *mut c_void,
        Ordering::Release,
    );
    MODULE_NEXT_W.store(
        module_next_w_fn as *const () as *mut c_void,
        Ordering::Release,
    );
    // Next is installed first so a First hook never observes an empty continuation slot.
    for step in [
        unsafe {
            attach(
                (&raw mut PROCESS_NEXT_OWNER).cast(),
                process_next_fn,
                process_next as *mut c_void,
                &PROCESS_NEXT,
            )
        },
        unsafe {
            attach(
                (&raw mut PROCESS_FIRST_OWNER).cast(),
                process_first_fn,
                process_first as *mut c_void,
                &PROCESS_FIRST,
            )
        },
        unsafe {
            attach(
                (&raw mut MODULE_NEXT_OWNER).cast(),
                module_next_fn,
                module_next as *mut c_void,
                &MODULE_NEXT,
            )
        },
        unsafe {
            attach(
                (&raw mut MODULE_FIRST_OWNER).cast(),
                module_first_fn,
                module_first as *mut c_void,
                &MODULE_FIRST,
            )
        },
        unsafe {
            attach(
                (&raw mut MODULE_NEXT_W_OWNER).cast(),
                module_next_w_fn,
                module_next_w as *mut c_void,
                &MODULE_NEXT_W,
            )
        },
        unsafe {
            attach(
                (&raw mut MODULE_FIRST_W_OWNER).cast(),
                module_first_w_fn,
                module_first_w as *mut c_void,
                &MODULE_FIRST_W,
            )
        },
    ] {
        if step != 0 {
            return step;
        }
    }
    INSTALLED.store(true, Ordering::Release);
    0
}
