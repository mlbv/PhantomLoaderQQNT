// SPDX-FileCopyrightText: 2026 movblock
// SPDX-License-Identifier: LGPL-3.0-or-later

//! Local-only runtime diagnostics collector. Records qsec configuration, report,
//! task, module and DLVM facts as append-only JSONL plus raw blobs. Nothing is
//! uploaded; files live outside the incident reporter's candidate set.

mod json;
pub use json::{json_bytes, json_wide};

use crate::{
    formatting::Text,
    hooks,
    runtime::{self, Lock},
};
use core::{
    ffi::c_void,
    fmt::Write,
    ptr,
    sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, AtomicU64, AtomicUsize, Ordering},
};
use platform::profile::{CONFIG_APPLY, CONFIG_GETTER, SECURITY_SEND, STORE_WRITE, TASK_EXECUTE};
use windows_sys::Win32::{
    Foundation::{
        ERROR_ALREADY_EXISTS, ERROR_BAD_EXE_FORMAT, ERROR_FILENAME_EXCED_RANGE,
        ERROR_PROC_NOT_FOUND, ERROR_WRITE_FAULT, FILETIME, HANDLE, HMODULE, INVALID_HANDLE_VALUE,
        MAX_PATH,
    },
    Storage::FileSystem::{
        CREATE_NEW, FILE_APPEND_DATA, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_WRITE_THROUGH,
        FILE_SHARE_READ, OPEN_ALWAYS,
    },
    System::Memory::{MEM_COMMIT, MEMORY_BASIC_INFORMATION, PAGE_GUARD, PAGE_NOACCESS},
};

pub const MAX_DIRECTORY_UNITS: usize = 180;

const CAPTURE_CAP_BYTES: u64 = 256 * 1024 * 1024;
const U64_DECIMAL_BYTES: usize = u64::MAX.ilog10() as usize + 1;
const U32_DECIMAL_BYTES: usize = u32::MAX.ilog10() as usize + 1;
const STEM_BYTES: usize =
    "diagnostics-".len() + U64_DECIMAL_BYTES + "-".len() + U32_DECIMAL_BYTES + 2;
const JSONL_BYTES: usize = STEM_BYTES + ".jsonl".len();
const BLOB_BYTES: usize = STEM_BYTES + "-".len() + U32_DECIMAL_BYTES + ".bin".len() + 2;
pub const LINE_BYTES: usize = 2048;

static ARMED: AtomicBool = AtomicBool::new(false);
static CAP_REACHED: AtomicBool = AtomicBool::new(false);
static LOCK: Lock = Lock::new();
static WRITTEN: AtomicU64 = AtomicU64::new(0);
static BLOBS: AtomicU32 = AtomicU32::new(0);
static TIME: AtomicUsize = AtomicUsize::new(0);
static FLUSH: AtomicUsize = AtomicUsize::new(0);
static ENUM_MODULES: AtomicUsize = AtomicUsize::new(0);

const MAX_MODULES: usize = 512;
static mut SEEN_MODULES: [usize; MAX_MODULES] = [0; MAX_MODULES];
static mut SEEN_COUNT: usize = 0;

type EnumModules = unsafe extern "system" fn(HANDLE, *mut usize, u32, *mut u32) -> i32;

static CONFIG_HOOKED: AtomicBool = AtomicBool::new(false);
static mut DIAGNOSTICS_OWNER: u8 = 0;
static CONFIG_ORIGINAL: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());
static CONFIG_SEEN: [AtomicU64; 128] = [const { AtomicU64::new(0) }; 128];

type ConfigGetter = unsafe extern "system" fn(*mut c_void, u32) -> i32;

static mut DIRECTORY: [u16; MAX_PATH as usize] = [0; MAX_PATH as usize];
static mut DIRECTORY_UNITS: usize = 0;
static mut STEM: Text<STEM_BYTES> = Text::new();
static mut JSONL: Text<JSONL_BYTES> = Text::new();

type Time = unsafe extern "system" fn(*mut FILETIME);
type Flush = unsafe extern "system" fn(HANDLE) -> i32;

pub fn armed() -> bool {
    ARMED.load(Ordering::Acquire)
}

pub fn status() -> u32 {
    if armed() { 1 } else { 0 }
}

unsafe fn now() -> u64 {
    let function = TIME.load(Ordering::Acquire);
    if function == 0 {
        return 0;
    }
    let function: Time = unsafe { core::mem::transmute(function) };
    let mut time = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    unsafe { function(&raw mut time) };
    (u64::from(time.dwHighDateTime) << 32) | u64::from(time.dwLowDateTime)
}

pub unsafe fn arm(directory: &[u16]) -> u32 {
    unsafe {
        if ARMED.load(Ordering::Acquire) {
            return ERROR_ALREADY_EXISTS;
        }
        if directory.is_empty() || directory.len() > MAX_DIRECTORY_UNITS {
            return ERROR_FILENAME_EXCED_RANGE;
        }
        let kernel = (runtime::api().get_module_handle_w)(windows_sys::w!("kernel32.dll"));
        macro_rules! resolve {
            ($name:literal, $signature:ty) => {
                match runtime::resolve(kernel, $name) {
                    Some(function) => core::mem::transmute::<
                        unsafe extern "system" fn() -> isize,
                        $signature,
                    >(function),
                    None => return ERROR_WRITE_FAULT,
                }
            };
        }
        let time: Time = resolve!(c"GetSystemTimeAsFileTime", Time);
        let flush: Flush = resolve!(c"FlushFileBuffers", Flush);
        TIME.store(time as usize, Ordering::Release);
        FLUSH.store(flush as usize, Ordering::Release);
        if let Some(enumerate) = runtime::resolve(kernel, c"K32EnumProcessModules") {
            ENUM_MODULES.store(enumerate as usize, Ordering::Release);
        }
        ptr::copy_nonoverlapping(
            directory.as_ptr(),
            (&raw mut DIRECTORY).cast::<u16>(),
            directory.len(),
        );
        DIRECTORY_UNITS = directory.len();
        let ticks = now();
        let pid = (runtime::api().get_current_process_id)();
        let stem = &mut *(&raw mut STEM);
        *stem = Text::new();
        let _ = write!(stem, "diagnostics-{ticks}-{pid}");
        let name = &mut *(&raw mut JSONL);
        *name = Text::new();
        let _ = write!(name, "{}.jsonl", stem.as_str());
        ARMED.store(true, Ordering::Release);
        let mut line = alloc::string::String::new();
        let _ = begin(&mut line, "session");
        let _ = write!(
            line,
            ",\"build\":\"{}\",\"wrapper_sha256\":\"{}\"}}",
            platform::profile::QQ_VERSION,
            platform::profile::WRAPPER_SHA256
        );
        event(line.as_bytes());
        let error = attach_wrapper_hooks();
        if error != 0 && error != ERROR_PROC_NOT_FOUND {
            let mut failure = Text::<128>::new();
            let _ = begin(&mut failure, "error");
            let _ = write!(failure, ",\"what\":\"configGetter\",\"error\":{error}}}");
            event(failure.as_bytes());
        }
        module_snapshot();
        0
    }
}

/// Records the effective value of a security-config key, deduplicated per key.
pub fn config_read(key: u32, value: i32) {
    if !armed() || key as usize >= CONFIG_SEEN.len() {
        return;
    }
    let packed = (1u64 << 32) | u64::from(value as u32);
    if CONFIG_SEEN[key as usize].swap(packed, Ordering::AcqRel) == packed {
        return;
    }
    let mut line = Text::<160>::new();
    let _ = begin(&mut line, "config");
    let _ = write!(line, ",\"key\":{key},\"value\":{value}}}");
    event(line.as_bytes());
}

unsafe extern "system" fn config_getter(object: *mut c_void, key: u32) -> i32 {
    let original = CONFIG_ORIGINAL.load(Ordering::Acquire);
    if original.is_null() {
        return 2;
    }
    let function: ConfigGetter = unsafe { core::mem::transmute(original) };
    let value = unsafe { function(object, key) };
    config_read(key, value);
    value
}

/// Installs the wrapper hooks once `wrapper.node` is mapped. Safe to call repeatedly.
pub fn attach_wrapper_hooks() -> u32 {
    if !armed() || ATTACHING.swap(true, Ordering::AcqRel) {
        return 0;
    }
    let module = unsafe { (runtime::api().get_module_handle_w)(windows_sys::w!("wrapper.node")) };
    let mut error = if module.is_null() {
        ERROR_PROC_NOT_FOUND
    } else {
        0
    };
    if !module.is_null() {
        unsafe {
            if !CONFIG_HOOKED.load(Ordering::Acquire) {
                let failure = install_config_getter();
                if failure == 0 {
                    CONFIG_HOOKED.store(true, Ordering::Release);
                } else {
                    report_hook_error("configGetter", failure, 1);
                    if error == 0 {
                        error = failure;
                    }
                }
            }
            if !CONFIG_APPLY_HOOKED.load(Ordering::Acquire) {
                let failure = install_config_apply();
                if failure == 0 {
                    CONFIG_APPLY_HOOKED.store(true, Ordering::Release);
                } else {
                    report_hook_error("configApply", failure, 16);
                    if error == 0 {
                        error = failure;
                    }
                }
            }
            if !TASK_HOOKED.load(Ordering::Acquire) {
                let failure = install_task_execute();
                if failure == 0 {
                    TASK_HOOKED.store(true, Ordering::Release);
                } else {
                    report_hook_error("taskExecute", failure, 2);
                    if error == 0 {
                        error = failure;
                    }
                }
            }
            if !STORE_HOOKED.load(Ordering::Acquire) {
                let failure = install_store_write();
                if failure == 0 {
                    STORE_HOOKED.store(true, Ordering::Release);
                } else {
                    report_hook_error("storeWrite", failure, 4);
                    if error == 0 {
                        error = failure;
                    }
                }
            }
            if !SECURITY_HOOKED.load(Ordering::Acquire) {
                let failure = install_security_send();
                if failure == 0 {
                    SECURITY_HOOKED.store(true, Ordering::Release);
                } else {
                    report_hook_error("securitySend", failure, 8);
                    if error == 0 {
                        error = failure;
                    }
                }
            }
        }
    }
    ATTACHING.store(false, Ordering::Release);
    error
}

unsafe fn install_config_getter() -> u32 {
    unsafe {
        let api = runtime::api();
        let module = (api.get_module_handle_w)(windows_sys::w!("wrapper.node"));
        if module.is_null() {
            return ERROR_PROC_NOT_FOUND;
        }
        let target = module.cast::<u8>().add(CONFIG_GETTER.rva);
        let prologue = CONFIG_GETTER.prologue;
        if core::slice::from_raw_parts(target, prologue.len()) != prologue {
            return ERROR_BAD_EXE_FORMAT;
        }
        match hooks::attach_slot(
            (&raw mut DIAGNOSTICS_OWNER).cast(),
            target.cast(),
            config_getter as *mut c_void,
            CONFIG_ORIGINAL.as_ptr(),
        ) {
            Ok(_) => 0,
            Err(error) => error,
        }
    }
}
const MAX_BLOB_BYTES: usize = 4 * 1024 * 1024;

static ATTACHING: AtomicBool = AtomicBool::new(false);
static TASK_HOOKED: AtomicBool = AtomicBool::new(false);
static STORE_HOOKED: AtomicBool = AtomicBool::new(false);
static SECURITY_HOOKED: AtomicBool = AtomicBool::new(false);
static TASK_ORIGINAL: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());
static STORE_ORIGINAL: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());
static SECURITY_ORIGINAL: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());
static REPORTED: AtomicU32 = AtomicU32::new(0);

type TaskExecute = unsafe extern "system" fn(*mut c_void) -> usize;
type StoreWrite = unsafe extern "system" fn(*mut c_void, *const u8, i32, u8, *const u8) -> usize;
type SecuritySend = unsafe extern "system" fn(*const u8, *const u8, u32, usize) -> usize;
type ConfigApply = unsafe extern "system" fn(*mut c_void, *const u8) -> i64;

static CONFIG_APPLY_HOOKED: AtomicBool = AtomicBool::new(false);
static CONFIG_APPLY_ORIGINAL: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());

unsafe fn readable(address: *const u8, length: usize) -> bool {
    unsafe {
        if address.is_null() || length == 0 {
            return false;
        }
        let api = runtime::api();
        let mut info = core::mem::zeroed::<MEMORY_BASIC_INFORMATION>();
        let mut current = address as usize;
        let end = match current.checked_add(length) {
            Some(value) => value,
            None => return false,
        };
        while current < end {
            if (api.virtual_query)(
                current as *const c_void,
                &mut info,
                size_of::<MEMORY_BASIC_INFORMATION>(),
            ) == 0
            {
                return false;
            }
            if info.State != MEM_COMMIT || info.Protect & (PAGE_NOACCESS | PAGE_GUARD) != 0 {
                return false;
            }
            let region_end = info.BaseAddress as usize + info.RegionSize;
            if region_end <= current {
                return false;
            }
            current = region_end;
        }
        true
    }
}

unsafe fn msvc_string(base: *const u8) -> Option<(*const u8, usize)> {
    unsafe {
        if !readable(base, 32) {
            return None;
        }
        let size = (base.add(16) as *const usize).read_unaligned();
        let capacity = (base.add(24) as *const usize).read_unaligned();
        if size == 0 || size > MAX_BLOB_BYTES {
            return None;
        }
        let data = if capacity >= 16 {
            if capacity > 64 * 1024 * 1024 || size > capacity {
                return None;
            }
            (base as *const *const u8).read_unaligned()
        } else {
            if size > 15 {
                return None;
            }
            base
        };
        if !readable(data, size) {
            return None;
        }
        Some((data, size))
    }
}

unsafe fn command_string(base: *const u8) -> Option<(*const u8, usize)> {
    unsafe {
        if let Some(value) = msvc_string(base) {
            return Some(value);
        }
        if base.is_null() {
            return None;
        }
        let mut length = 0;
        while length < 1024 {
            if !readable(base.add(length), 1) {
                return None;
            }
            if *base.add(length) == 0 {
                return Some((base, length));
            }
            length += 1;
        }
        None
    }
}

fn report_hook_error(name: &str, error: u32, bit: u32) {
    if REPORTED.fetch_or(bit, Ordering::AcqRel) & bit != 0 {
        return;
    }
    let mut line = Text::<160>::new();
    let _ = begin(&mut line, "error");
    let _ = write!(line, ",\"hook\":\"{name}\",\"error\":{error}}}");
    event(line.as_bytes());
}

unsafe extern "system" fn task_execute(task: *mut c_void) -> usize {
    unsafe {
        let original = TASK_ORIGINAL.load(Ordering::Acquire);
        if original.is_null() {
            return 0;
        }
        let base = task.cast::<u8>();
        let mut kind: i64 = -1;
        let mut payload_name = None;
        let mut payload_bytes = 0usize;
        if armed() {
            if readable(base.add(0x30), 4) {
                kind = i64::from((base.add(0x30) as *const i32).read_unaligned());
            }
            if let Some((data, length)) = msvc_string(base.add(0x100)) {
                if length <= MAX_BLOB_BYTES {
                    payload_bytes = length;
                    payload_name = blob(data, length);
                }
            }
        }
        let function: TaskExecute = core::mem::transmute(original);
        let result = function(task);
        if armed() {
            let mut result_name = None;
            let mut result_bytes = 0usize;
            if let Some((data, length)) = msvc_string(base.add(0x130)) {
                if length <= MAX_BLOB_BYTES {
                    result_bytes = length;
                    result_name = blob(data, length);
                }
            }
            let mut line = alloc::string::String::new();
            let _ = begin(&mut line, "task");
            let _ = write!(
                line,
                ",\"type\":{kind},\"payload_bytes\":{payload_bytes},\"result_bytes\":{result_bytes}"
            );
            if let Some(value) = &payload_name {
                let _ = write!(line, ",\"payload\":");
                let _ = json_bytes(&mut line, value.as_str().as_bytes());
            }
            if let Some(value) = &result_name {
                let _ = write!(line, ",\"result\":");
                let _ = json_bytes(&mut line, value.as_str().as_bytes());
            }
            let _ = write!(&mut line, "}}");
            event(line.as_bytes());
        }
        result
    }
}

unsafe extern "system" fn store_write(
    this: *mut c_void,
    payload: *const u8,
    kind: i32,
    flag: u8,
    extra: *const u8,
) -> usize {
    unsafe {
        let original = STORE_ORIGINAL.load(Ordering::Acquire);
        if original.is_null() {
            return 0;
        }
        if armed() {
            let mut line = alloc::string::String::new();
            let _ = begin(&mut line, "store");
            let _ = write!(line, ",\"kind\":{kind},\"flag\":{flag}");
            if let Some((data, length)) = msvc_string(payload) {
                if length <= MAX_BLOB_BYTES {
                    if let Some(value) = blob(data, length) {
                        let _ = write!(line, ",\"payload_bytes\":{length},\"payload\":");
                        let _ = json_bytes(&mut line, value.as_str().as_bytes());
                    }
                }
            }
            if let Some((data, length)) = msvc_string(extra) {
                if length <= MAX_BLOB_BYTES {
                    if let Some(value) = blob(data, length) {
                        let _ = write!(line, ",\"extra_bytes\":{length},\"extra\":");
                        let _ = json_bytes(&mut line, value.as_str().as_bytes());
                    }
                }
            }
            let _ = write!(&mut line, "}}");
            event(line.as_bytes());
        }
        let function: StoreWrite = core::mem::transmute(original);
        function(this, payload, kind, flag, extra)
    }
}

unsafe extern "system" fn security_send(
    command: *const u8,
    payload: *const u8,
    length: u32,
    sequence: usize,
) -> usize {
    unsafe {
        let original = SECURITY_ORIGINAL.load(Ordering::Acquire);
        if original.is_null() {
            return 0;
        }
        if armed() {
            let bytes = length as usize;
            let name = if bytes != 0 && bytes <= MAX_BLOB_BYTES && readable(payload, bytes) {
                blob(payload, bytes)
            } else {
                None
            };
            let mut line = alloc::string::String::new();
            let _ = begin(&mut line, "msf");
            let _ = write!(line, ",\"seq\":{sequence},\"len\":{bytes},\"cmd\":");
            match command_string(command) {
                Some((data, size)) => {
                    let _ = json_bytes(&mut line, core::slice::from_raw_parts(data, size));
                }
                None => {
                    let _ = line.write_str("null");
                }
            }
            let _ = write!(line, ",\"blob\":");
            match &name {
                Some(value) => {
                    let _ = json_bytes(&mut line, value.as_str().as_bytes());
                }
                None => {
                    let _ = line.write_str("null");
                }
            }
            let _ = write!(&mut line, "}}");
            event(line.as_bytes());
        }
        let function: SecuritySend = core::mem::transmute(original);
        function(command, payload, length, sequence)
    }
}

unsafe fn record_config_apply(vector: *const u8) {
    unsafe {
        if !readable(vector, 16) {
            return;
        }
        let first = (vector as *const usize).read_unaligned();
        let last = (vector.add(8) as *const usize).read_unaligned();
        if first == 0 || last < first {
            return;
        }
        let stride = 0x28usize;
        let count = (last - first) / stride;
        if count == 0 || count > 4096 {
            return;
        }
        let bytes = count * stride;
        if !readable(first as *const u8, bytes) {
            return;
        }
        let mut line = alloc::string::String::new();
        let _ = begin(&mut line, "config_apply");
        let _ = write!(line, ",\"count\":{count},\"entries\":[");
        for index in 0..count {
            let record = (first + index * stride) as *const u8;
            let id = (record.add(0x20) as *const u32).read_unaligned();
            let raw = (record.add(0x24) as *const u32).read_unaligned();
            if index != 0 {
                line.push(',');
            }
            let _ = write!(line, "[{id},{raw}]");
        }
        let _ = write!(line, "]");
        if let Some(value) = blob(first as *const u8, bytes) {
            let _ = write!(line, ",\"records\":");
            let _ = json_bytes(&mut line, value.as_str().as_bytes());
        }
        let _ = write!(line, "}}");
        event(line.as_bytes());
    }
}

unsafe extern "system" fn config_apply(config: *mut c_void, vector: *const u8) -> i64 {
    unsafe {
        let original = CONFIG_APPLY_ORIGINAL.load(Ordering::Acquire);
        if original.is_null() {
            return 0;
        }
        if armed() {
            record_config_apply(vector);
        }
        let function: ConfigApply = core::mem::transmute(original);
        function(config, vector)
    }
}

unsafe fn install_config_apply() -> u32 {
    unsafe {
        let module = (runtime::api().get_module_handle_w)(windows_sys::w!("wrapper.node"));
        if module.is_null() {
            return ERROR_PROC_NOT_FOUND;
        }
        attach_site(
            module.cast::<u8>().add(CONFIG_APPLY.rva),
            CONFIG_APPLY.prologue,
            config_apply as *mut c_void,
            CONFIG_APPLY_ORIGINAL.as_ptr(),
        )
    }
}

unsafe fn attach_site(
    target: *const u8,
    prologue: &[u8],
    replacement: *mut c_void,
    slot: *mut *mut c_void,
) -> u32 {
    unsafe {
        if core::slice::from_raw_parts(target, prologue.len()) != prologue {
            return ERROR_BAD_EXE_FORMAT;
        }
        match hooks::attach_slot(
            (&raw mut DIAGNOSTICS_OWNER).cast(),
            target.cast_mut().cast(),
            replacement,
            slot,
        ) {
            Ok(_) => 0,
            Err(error) => error,
        }
    }
}

unsafe fn install_task_execute() -> u32 {
    unsafe {
        let module = (runtime::api().get_module_handle_w)(windows_sys::w!("wrapper.node"));
        if module.is_null() {
            return ERROR_PROC_NOT_FOUND;
        }
        attach_site(
            module.cast::<u8>().add(TASK_EXECUTE.rva),
            TASK_EXECUTE.prologue,
            task_execute as *mut c_void,
            TASK_ORIGINAL.as_ptr(),
        )
    }
}

unsafe fn install_store_write() -> u32 {
    unsafe {
        let module = (runtime::api().get_module_handle_w)(windows_sys::w!("wrapper.node"));
        if module.is_null() {
            return ERROR_PROC_NOT_FOUND;
        }
        attach_site(
            module.cast::<u8>().add(STORE_WRITE.rva),
            STORE_WRITE.prologue,
            store_write as *mut c_void,
            STORE_ORIGINAL.as_ptr(),
        )
    }
}

unsafe fn install_security_send() -> u32 {
    unsafe {
        let module = (runtime::api().get_module_handle_w)(windows_sys::w!("wrapper.node"));
        if module.is_null() {
            return ERROR_PROC_NOT_FOUND;
        }
        attach_site(
            module.cast::<u8>().add(SECURITY_SEND.rva),
            SECURITY_SEND.prologue,
            security_send as *mut c_void,
            SECURITY_ORIGINAL.as_ptr(),
        )
    }
}

/// Marks a module base as observed. Returns true the first time a base is seen.
pub fn note_module(base: usize) -> bool {
    if base == 0 {
        return false;
    }
    let _guard = LOCK.lock();
    unsafe {
        let seen = &mut *(&raw mut SEEN_MODULES);
        let count = SEEN_COUNT;
        for index in 0..count {
            if seen[index] == base {
                return false;
            }
        }
        if count < MAX_MODULES {
            seen[count] = base;
            SEEN_COUNT = count + 1;
        }
        true
    }
}

/// Enumerates the current process modules and records any not yet observed.
/// Call from normal (non loader-lock) contexts such as the qsec hooks.
pub fn module_snapshot() {
    if !armed() {
        return;
    }
    let function = ENUM_MODULES.load(Ordering::Acquire);
    if function == 0 {
        return;
    }
    let function: EnumModules = unsafe { core::mem::transmute(function) };
    let mut modules = alloc::vec::Vec::new();
    modules.resize(MAX_MODULES, 0);
    let mut needed = 0u32;
    let api = runtime::api();
    let ok = unsafe {
        function(
            (api.get_current_process)(),
            modules.as_mut_ptr(),
            (MAX_MODULES * size_of::<usize>()) as u32,
            &mut needed,
        )
    };
    if ok == 0 {
        return;
    }
    let count = (needed as usize / size_of::<usize>()).min(MAX_MODULES);
    for index in 0..count {
        let module = modules[index];
        if !note_module(module) {
            continue;
        }
        let mut path = [0u16; MAX_PATH as usize];
        let length = unsafe {
            (api.get_module_file_name_w)(module as HMODULE, path.as_mut_ptr(), path.len() as u32)
                as usize
        };
        if length == 0 || length >= path.len() {
            continue;
        }
        let mut line = alloc::string::String::new();
        let _ = begin(&mut line, "module");
        let _ = write!(line, ",\"via\":\"snapshot\",\"path\":");
        let _ = json_wide(&mut line, &path[..length]);
        let size = unsafe {
            runtime::image_headers(module as *const u8)
                .OptionalHeader
                .SizeOfImage
        };
        let _ = write!(line, ",\"base\":\"0x{module:x}\",\"size\":{size}}}");
        event(line.as_bytes());
    }
}

unsafe fn write_named(
    name: &str,
    data: *const u8,
    bytes: usize,
    disposition: u32,
    flush: bool,
) -> u32 {
    unsafe {
        let mut path = [0u16; MAX_PATH as usize];
        let length = DIRECTORY_UNITS;
        if length + 1 + name.len() >= path.len() {
            return ERROR_FILENAME_EXCED_RANGE;
        }
        ptr::copy_nonoverlapping(
            (&raw const DIRECTORY).cast::<u16>(),
            path.as_mut_ptr(),
            length,
        );
        path[length] = b'\\' as u16;
        for (index, byte) in name.bytes().enumerate() {
            path[length + 1 + index] = u16::from(byte);
        }
        let api = runtime::api();
        let file = (api.create_file_w)(
            path.as_ptr(),
            FILE_APPEND_DATA,
            FILE_SHARE_READ,
            ptr::null(),
            disposition,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH,
            ptr::null_mut(),
        );
        if file == INVALID_HANDLE_VALUE {
            return (api.get_last_error)();
        }
        let mut error = 0;
        let mut remaining = bytes;
        let mut current = data;
        while remaining != 0 {
            let mut written = 0;
            if (api.write_file)(
                file,
                current.cast(),
                remaining.min(u32::MAX as usize) as u32,
                &mut written,
                ptr::null_mut(),
            ) == 0
            {
                error = (api.get_last_error)();
                break;
            }
            if written == 0 {
                error = ERROR_WRITE_FAULT;
                break;
            }
            current = current.add(written as usize);
            remaining -= written as usize;
        }
        if flush {
            let function = FLUSH.load(Ordering::Acquire);
            if error == 0 && function != 0 {
                let function: Flush = core::mem::transmute(function);
                if function(file) == 0 {
                    error = (api.get_last_error)();
                }
            }
        }
        if (api.close_handle)(file) == 0 && error == 0 {
            error = (api.get_last_error)();
        }
        error
    }
}

unsafe fn append(name: &str, data: *const u8, bytes: usize) -> u32 {
    unsafe {
        let total = WRITTEN.load(Ordering::Relaxed);
        if total.saturating_add(bytes as u64) > CAPTURE_CAP_BYTES {
            if !CAP_REACHED.swap(true, Ordering::AcqRel) {
                let mut line = Text::<256>::new();
                let _ = begin(&mut line, "cap");
                let _ = write!(line, ",\"bytes\":{total}}}");
                let error = write_named(
                    name,
                    line.as_bytes().as_ptr(),
                    line.as_bytes().len(),
                    OPEN_ALWAYS,
                    false,
                );
                if error == 0 {
                    WRITTEN.fetch_add(line.as_bytes().len() as u64, Ordering::Relaxed);
                }
            }
            return ERROR_WRITE_FAULT;
        }
        let error = write_named(name, data, bytes, OPEN_ALWAYS, false);
        if error == 0 {
            WRITTEN.fetch_add(bytes as u64, Ordering::Relaxed);
        }
        error
    }
}

pub fn event(line: &[u8]) {
    if !armed() || line.is_empty() {
        return;
    }
    let _guard = LOCK.lock();
    let _ = attach_wrapper_hooks();
    unsafe {
        let name = (&*((&raw const JSONL).cast::<Text<JSONL_BYTES>>())).as_str();
        let total = WRITTEN.load(Ordering::Relaxed);
        if total.saturating_add(line.len() as u64 + 1) > CAPTURE_CAP_BYTES {
            if !CAP_REACHED.swap(true, Ordering::AcqRel) {
                let mut cap = Text::<256>::new();
                let _ = begin(&mut cap, "cap");
                let _ = write!(cap, ",\"bytes\":{total}}}");
                let bytes = cap.as_bytes();
                if write_named(name, bytes.as_ptr(), bytes.len(), OPEN_ALWAYS, false) == 0 {
                    WRITTEN.fetch_add(bytes.len() as u64, Ordering::Relaxed);
                }
            }
            return;
        }
        let mut buffer = alloc::vec::Vec::with_capacity(line.len() + 1);
        buffer.extend_from_slice(line);
        buffer.push(b'\n');
        let _ = append(name, buffer.as_ptr(), buffer.len());
    }
}

/// Writes a raw blob and returns its file name, or None when recording is off or full.
pub unsafe fn blob(data: *const u8, bytes: usize) -> Option<Text<BLOB_BYTES>> {
    unsafe {
        if !armed() || bytes == 0 || data.is_null() {
            return None;
        }
        if WRITTEN.load(Ordering::Relaxed).saturating_add(bytes as u64) > CAPTURE_CAP_BYTES {
            return None;
        }
        let counter = BLOBS.fetch_add(1, Ordering::AcqRel);
        let mut name = Text::<BLOB_BYTES>::new();
        let stem = &*((&raw const STEM).cast::<Text<STEM_BYTES>>());
        let _ = write!(name, "{}-{counter}.bin", stem.as_str());
        let _guard = LOCK.lock();
        let file_name = name.as_str();
        if file_name.len() >= BLOB_BYTES {
            return None;
        }
        let error = write_named(file_name, data, bytes, CREATE_NEW, true);
        if error != 0 {
            return None;
        }
        WRITTEN.fetch_add(bytes as u64, Ordering::Relaxed);
        Some(name)
    }
}

/// Writes the common JSON prefix: {"t":"<filetime>","src":"<src>","pid":<pid>
pub fn begin(out: &mut impl Write, source: &str) -> core::fmt::Result {
    let ticks = unsafe { now() };
    let pid = unsafe { (runtime::api().get_current_process_id)() };
    write!(
        out,
        "{{\"t\":\"{ticks}\",\"src\":\"{source}\",\"pid\":{pid}"
    )
}

/// Appends a JavaScript-originated event. `fields` is a JSON fragment without outer braces.
pub fn js_event(source: &str, fields: &str) {
    if !armed() {
        return;
    }
    let mut line = alloc::string::String::new();
    let _ = begin(&mut line, source);
    let _ = write!(&mut line, ",{fields}}}");
    event(line.as_bytes());
}
