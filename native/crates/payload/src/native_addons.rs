// SPDX-FileCopyrightText: 2026 movblock
// SPDX-License-Identifier: LGPL-3.0-or-later

//! Hides plugin-declared native addon paths from qsec module enumeration.
//!
//! Two layers:
//! - A process-wide K32EnumProcessModules filter. Declared modules are removed from the
//!   returned HMODULE array for every caller, so qsec and any other in-process enumerator see
//!   the same module set as a stock QQNT process without the plugin.
//! - A ToolHelp filter for process and module snapshots: the resident launcher process is
//!   omitted and declared addon modules are omitted from stack-symbolisation snapshots.
//! - A fallback filter on the task-12 trust predicate at 0x2fe47d0, which returns the
//!   "skip" value for declared paths before the Authenticode verifier runs.
//!
//! The declared prefixes come from plugin manifests and are registered before plugin onLoad.

use alloc::vec::Vec;
use core::{
    cell::UnsafeCell,
    ffi::c_void,
    mem, ptr,
    sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, Ordering},
};
use platform::profile::NATIVE_ADDON_FILTER;
use windows_sys::Win32::Foundation::{
    ERROR_ALREADY_EXISTS, ERROR_BAD_EXE_FORMAT, ERROR_PROC_NOT_FOUND, HANDLE, HMODULE,
};

use crate::{hooks, protection, reentry, runtime, toolhelp};

pub const MAX_PREFIXES: usize = 64;
pub const MAX_PREFIX_UNITS: usize = 1024;

const CSTR_EQUAL: i32 = 2;
const MODULE_PATH_UNITS: usize = 1024;

struct Shared<T>(UnsafeCell<T>);
unsafe impl<T> Sync for Shared<T> {}

static LOCK: runtime::Lock = runtime::Lock::new();
static PREFIXES: Shared<Vec<Vec<u16>>> = Shared(UnsafeCell::new(Vec::new()));
static COMPARE: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());

static HOOKED: AtomicBool = AtomicBool::new(false);
static STATUS: AtomicU32 = AtomicU32::new(0);
static ORIGINAL: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());
static mut OWNER: u8 = 0;

static ENUM_HOOKED: AtomicBool = AtomicBool::new(false);
static ENUM_STATUS: AtomicU32 = AtomicU32::new(0);
static ENUM_ORIGINAL: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());
static mut ENUM_OWNER: u8 = 0;
static GET_FILE_NAME: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());

type TrustPredicate = unsafe extern "system" fn(*const u16, *const u8) -> i64;
type CompareStringOrdinal = unsafe extern "system" fn(*const u16, i32, *const u16, i32, i32) -> i32;
type EnumProcessModules = unsafe extern "system" fn(HANDLE, *mut HMODULE, u32, *mut u32) -> i32;
type GetModuleFileNameW = unsafe extern "system" fn(HMODULE, *mut u16, u32) -> u32;

pub(crate) fn ascii_lower(unit: u16) -> u16 {
    if (b'A' as u16..=b'Z' as u16).contains(&unit) {
        unit + (b'a' as u16 - b'A' as u16)
    } else {
        unit
    }
}

fn prefix_matches(path: *const u16, len: usize, prefix: &[u16]) -> bool {
    if len < prefix.len() {
        return false;
    }
    let compare = COMPARE.load(Ordering::Acquire);
    let equal = if compare.is_null() {
        false
    } else {
        let compare: CompareStringOrdinal = unsafe { mem::transmute(compare) };
        (unsafe {
            compare(
                path,
                prefix.len() as i32,
                prefix.as_ptr(),
                prefix.len() as i32,
                1,
            )
        }) == CSTR_EQUAL
    };
    let equal = equal
        || (0..prefix.len())
            .all(|index| ascii_lower(unsafe { *path.add(index) }) == ascii_lower(prefix[index]));
    if !equal {
        return false;
    }
    if len == prefix.len() || prefix.last() == Some(&(b'\\' as u16)) {
        return true;
    }
    let next = unsafe { *path.add(prefix.len()) };
    next == b'\\' as u16 || next == b'/' as u16
}

pub(crate) fn path_matches_units(path: *const u16, len: usize) -> bool {
    if path.is_null() || len == 0 {
        return false;
    }
    let _guard = LOCK.lock();
    let prefixes = unsafe { &*PREFIXES.0.get() };
    prefixes
        .iter()
        .any(|prefix| prefix_matches(path, len, prefix))
}

unsafe fn path_matches(path: *const u16) -> bool {
    if path.is_null() {
        return false;
    }
    let len = unsafe { runtime::wcslen(path) };
    path_matches_units(path, len)
}

fn expected_empty(expected: *const u8) -> bool {
    if expected.is_null() {
        return false;
    }
    unsafe {
        let flag = *expected;
        if flag & 1 != 0 {
            ptr::read_unaligned(expected.add(8).cast::<u64>()) == 0
        } else {
            (flag >> 1) == 0
        }
    }
}

unsafe extern "system" fn trust_filter(path: *const u16, expected: *const u8) -> i64 {
    if expected_empty(expected) && unsafe { path_matches(path) } {
        return 1;
    }
    let original = ORIGINAL.load(Ordering::Acquire);
    if original.is_null() {
        return 0;
    }
    let predicate: TrustPredicate = unsafe { mem::transmute(original) };
    unsafe { predicate(path, expected) }
}

fn resolve_compare(base: HMODULE) -> Option<CompareStringOrdinal> {
    let address = unsafe { runtime::resolve(base, c"CompareStringOrdinal") }?;
    Some(unsafe { mem::transmute(address) })
}

unsafe fn install_compare() {
    if !COMPARE.load(Ordering::Acquire).is_null() {
        return;
    }
    let kernel = unsafe { (runtime::api().get_module_handle_w)(windows_sys::w!("kernel32.dll")) };
    if kernel.is_null() {
        return;
    }
    if let Some(compare) = resolve_compare(kernel) {
        COMPARE.store(compare as *const () as *mut c_void, Ordering::Release);
    }
}

unsafe extern "system" fn enum_modules(
    process: HANDLE,
    modules: *mut HMODULE,
    size: u32,
    needed: *mut u32,
) -> i32 {
    unsafe {
        let original = ENUM_ORIGINAL.load(Ordering::Acquire);
        if original.is_null() {
            return 0;
        }
        let enumerate: EnumProcessModules = mem::transmute(original);
        let result = enumerate(process, modules, size, needed);
        if result == 0 || modules.is_null() || needed.is_null() || *needed > size {
            return result;
        }
        let _suppression = reentry::Suppression::enter();
        if !protection::is_current_process(process) {
            return result;
        }
        let get_name = GET_FILE_NAME.load(Ordering::Acquire);
        if get_name.is_null() {
            return result;
        }
        let get_name: GetModuleFileNameW = mem::transmute(get_name);
        let count = (*needed as usize) / mem::size_of::<HMODULE>();
        let mut kept = 0usize;
        let mut path = [0u16; MODULE_PATH_UNITS];
        for index in 0..count {
            let module = *modules.add(index);
            let length = get_name(module, path.as_mut_ptr(), MODULE_PATH_UNITS as u32) as usize;
            let drop = length > 0
                && length < MODULE_PATH_UNITS
                && path_matches_units(path.as_ptr(), length);
            if !drop {
                *modules.add(kept) = module;
                kept += 1;
            }
        }
        *needed = (kept * mem::size_of::<HMODULE>()) as u32;
        result
    }
}

/// Registers one normalized plugin-owned path prefix. Returns the current prefix count.
pub fn register(path: &[u16]) -> u32 {
    if path.is_empty() || path.len() > MAX_PREFIX_UNITS {
        return 0;
    }
    let mut normalized = Vec::with_capacity(path.len());
    for &unit in path {
        normalized.push(if unit == b'/' as u16 {
            b'\\' as u16
        } else {
            unit
        });
    }
    let _guard = LOCK.lock();
    let prefixes = unsafe { &mut *PREFIXES.0.get() };
    if prefixes.iter().any(|prefix| prefix == &normalized) {
        return prefixes.len() as u32;
    }
    if prefixes.len() >= MAX_PREFIXES {
        return 0;
    }
    prefixes.push(normalized);
    prefixes.len() as u32
}

/// Installs the process-wide K32EnumProcessModules filter. Returns 0 on success.
pub fn install_enumeration() -> u32 {
    if ENUM_HOOKED.load(Ordering::Acquire) {
        return 0;
    }
    let kernel = unsafe { (runtime::api().get_module_handle_w)(windows_sys::w!("kernel32.dll")) };
    if kernel.is_null() {
        return ERROR_PROC_NOT_FOUND;
    }
    let enumerate = match unsafe { runtime::resolve(kernel, c"K32EnumProcessModules") } {
        Some(function) => function,
        None => return ERROR_PROC_NOT_FOUND,
    };
    let get_name = match unsafe { runtime::resolve(kernel, c"GetModuleFileNameW") } {
        Some(function) => function,
        None => return ERROR_PROC_NOT_FOUND,
    };
    GET_FILE_NAME.store(get_name as *const () as *mut c_void, Ordering::Release);
    if ENUM_HOOKED.swap(true, Ordering::AcqRel) {
        return 0;
    }
    match unsafe {
        hooks::attach_slot(
            (&raw mut ENUM_OWNER).cast(),
            enumerate as *mut c_void,
            enum_modules as *mut c_void,
            ENUM_ORIGINAL.as_ptr(),
        )
    } {
        Ok(_) => {
            ENUM_STATUS.store(1, Ordering::Release);
            0
        }
        Err(error) => {
            ENUM_HOOKED.store(false, Ordering::Release);
            ENUM_STATUS.store(error, Ordering::Release);
            error
        }
    }
}

/// Installs the task-12 predicate filter on the loaded wrapper. Returns 0 on success.
pub fn install() -> u32 {
    if HOOKED.load(Ordering::Acquire) {
        return 0;
    }
    let module = unsafe { (runtime::api().get_module_handle_w)(windows_sys::w!("wrapper.node")) };
    if module.is_null() {
        return ERROR_PROC_NOT_FOUND;
    }
    if HOOKED.swap(true, Ordering::AcqRel) {
        return 0;
    }
    unsafe { install_compare() };
    let target = unsafe { module.cast::<u8>().add(NATIVE_ADDON_FILTER.rva) };
    let prologue = NATIVE_ADDON_FILTER.prologue;
    if unsafe { core::slice::from_raw_parts(target, prologue.len()) } != prologue {
        HOOKED.store(false, Ordering::Release);
        STATUS.store(ERROR_BAD_EXE_FORMAT, Ordering::Release);
        return ERROR_BAD_EXE_FORMAT;
    }
    match unsafe {
        hooks::attach_slot(
            (&raw mut OWNER).cast(),
            target as *mut c_void,
            trust_filter as *mut c_void,
            ORIGINAL.as_ptr(),
        )
    } {
        Ok(_) => {
            STATUS.store(1, Ordering::Release);
            0
        }
        Err(error) => {
            HOOKED.store(false, Ordering::Release);
            STATUS.store(error, Ordering::Release);
            error
        }
    }
}

pub fn status() -> u32 {
    let predicate = if STATUS.load(Ordering::Acquire) == 1 {
        1
    } else {
        0
    };
    let enumeration = if ENUM_STATUS.load(Ordering::Acquire) == 1 {
        2
    } else {
        0
    };
    predicate | enumeration
}

type LdrLoad = unsafe extern "system" fn(*mut u16, *mut u32, *mut c_void, *mut HMODULE) -> i32;

static OBSERVER_HOOKED: AtomicBool = AtomicBool::new(false);
static OBSERVER_LOAD: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());
static mut OBSERVER_OWNER: u8 = 0;

unsafe extern "system" fn load_observer(
    search: *mut u16,
    flags: *mut u32,
    name: *mut c_void,
    module: *mut HMODULE,
) -> i32 {
    unsafe {
        let original = OBSERVER_LOAD.load(Ordering::Acquire);
        if original.is_null() {
            return 0;
        }
        let load: LdrLoad = mem::transmute(original);
        let result = load(search, flags, name, module);
        let _suppression = reentry::Suppression::enter();
        let api = runtime::api();
        let last_error = (api.get_last_error)();
        if result >= 0 && !(api.get_module_handle_w)(windows_sys::w!("wrapper.node")).is_null() {
            let _ = install();
        }
        (api.set_last_error)(last_error);
        result
    }
}

/// Installs the enumeration filter, then the wrapper predicate/observer as needed.
pub fn arm() -> u32 {
    let enumeration = install_enumeration();
    if enumeration != 0 {
        return enumeration;
    }
    let toolhelp = toolhelp::install();
    if toolhelp != 0 {
        return toolhelp;
    }
    let module = unsafe { (runtime::api().get_module_handle_w)(windows_sys::w!("wrapper.node")) };
    if !module.is_null() {
        return install();
    }
    if OBSERVER_HOOKED.load(Ordering::Acquire) {
        return 0;
    }
    if OBSERVER_HOOKED.swap(true, Ordering::AcqRel) {
        return 0;
    }
    let ntdll = unsafe { (runtime::api().get_module_handle_w)(windows_sys::w!("ntdll.dll")) };
    if ntdll.is_null() {
        OBSERVER_HOOKED.store(false, Ordering::Release);
        return ERROR_PROC_NOT_FOUND;
    }
    let function = match unsafe { runtime::resolve(ntdll, c"LdrLoadDll") } {
        Some(function) => function,
        None => {
            OBSERVER_HOOKED.store(false, Ordering::Release);
            return ERROR_PROC_NOT_FOUND;
        }
    };
    match unsafe {
        hooks::attach_slot(
            (&raw mut OBSERVER_OWNER).cast(),
            function as *mut c_void,
            load_observer as *mut c_void,
            OBSERVER_LOAD.as_ptr(),
        )
    } {
        Ok(_) => 0,
        Err(error) => {
            OBSERVER_HOOKED.store(false, Ordering::Release);
            if error == ERROR_ALREADY_EXISTS {
                0
            } else {
                error
            }
        }
    }
}

#[cfg(feature = "fixture-api")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn FixtureArmNativeAddonEnumeration(path: *const u16, length: usize) -> u32 {
    register(unsafe { core::slice::from_raw_parts(path, length) });
    install_enumeration()
}

#[cfg(test)]
mod tests {
    use super::{ascii_lower, prefix_matches};
    use alloc::vec::Vec;

    #[test]
    fn ascii_case_folds() {
        assert_eq!(ascii_lower(b'A' as u16), b'a' as u16);
        assert_eq!(ascii_lower(b'a' as u16), b'a' as u16);
    }

    #[test]
    fn prefix_requires_separator() {
        let prefix: Vec<u16> = "C:\\plugins\\x".encode_utf16().collect();
        let exact: Vec<u16> = "C:\\plugins\\x".encode_utf16().collect();
        let child: Vec<u16> = "C:\\plugins\\x\\addon.node".encode_utf16().collect();
        let sibling: Vec<u16> = "C:\\plugins\\xy\\addon.node".encode_utf16().collect();
        assert!(prefix_matches(exact.as_ptr(), exact.len(), &prefix));
        assert!(prefix_matches(child.as_ptr(), child.len(), &prefix));
        assert!(!prefix_matches(sibling.as_ptr(), sibling.len(), &prefix));
    }
}
