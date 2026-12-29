// SPDX-FileCopyrightText: 2026 movblock
// SPDX-License-Identifier: LGPL-3.0-or-later

use std::{
    ffi::{OsStr, OsString},
    fs::{self, File},
    io,
    mem::{size_of, zeroed},
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    ptr::{null, null_mut},
    sync::OnceLock,
};
use windows::{
    Win32::{
        System::Com::{
            CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
            CoUninitialize, IPersistFile, STGM_READ,
        },
        UI::{
            Shell::{IShellLinkW, SLGP_RAWPATH, ShellLink},
            WindowsAndMessaging::{SHOW_WINDOW_CMD, SW_SHOWNORMAL as SHORTCUT_SHOW_NORMAL},
        },
    },
    core::{Interface, PCWSTR},
};
use windows_sys::Win32::{
    Foundation::{
        ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_FILES, ERROR_PATH_NOT_FOUND, ERROR_SUCCESS,
        GetLastError, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
    },
    Globalization::{CSTR_EQUAL, CompareStringOrdinal},
    Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation},
    Storage::FileSystem::{
        FILE_ID_INFO, FileIdInfo, GetFileInformationByHandleEx, GetLongPathNameW, ReplaceFileW,
    },
    System::{
        Com::{CoCreateGuid, CoTaskMemFree},
        Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
            TH32CS_SNAPPROCESS,
        },
        Registry::{
            HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, RRF_RT_REG_EXPAND_SZ, RRF_RT_REG_SZ,
            RRF_SUBKEY_WOW6432KEY, RRF_SUBKEY_WOW6464KEY, RegGetValueW,
        },
        Threading::{
            CREATE_NO_WINDOW, CreateEventW, EVENT_MODIFY_STATE, GetCurrentProcess,
            GetExitCodeProcess, INFINITE, OpenEventW, OpenProcess, OpenProcessToken,
            PROCESS_SYNCHRONIZE, SetEvent, WaitForMultipleObjects, WaitForSingleObject,
        },
    },
    UI::{
        Shell::{
            FOLDERID_Desktop, FOLDERID_LocalAppData, FOLDERID_ProgramFiles, SEE_MASK_NO_CONSOLE,
            SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, SHGetKnownFolderPath,
            ShellExecuteExW,
        },
        WindowsAndMessaging::{
            MB_ICONERROR, MB_ICONINFORMATION, MB_OK, MessageBoxW, SW_SHOWNORMAL,
        },
    },
};

use crate::Result;

#[derive(Clone, Copy)]
pub enum Folder {
    Desktop,
    LocalAppData,
    ProgramFiles,
}

pub fn known_folder(folder: Folder) -> Result<PathBuf> {
    let id = match folder {
        Folder::Desktop => &FOLDERID_Desktop,
        Folder::LocalAppData => &FOLDERID_LocalAppData,
        Folder::ProgramFiles => &FOLDERID_ProgramFiles,
    };
    let mut path = null_mut();
    hresult("SHGetKnownFolderPath", unsafe {
        SHGetKnownFolderPath(id, 0, null_mut(), &mut path)
    })?;
    let result = unsafe {
        let mut length = 0;
        while *path.add(length) != 0 {
            length += 1;
        }
        PathBuf::from(OsString::from_wide(std::slice::from_raw_parts(
            path, length,
        )))
    };
    unsafe { CoTaskMemFree(path.cast()) };
    Ok(result)
}

pub fn default_profile_directory() -> Result<PathBuf> {
    Ok(known_folder(Folder::LocalAppData)?.join("PhantomLoaderQQNT/profile"))
}

pub fn discover_qq() -> Result<PathBuf> {
    let key = wide(OsStr::new(r"Software\Tencent\QQNT"))?;
    let mut candidates = Vec::new();
    for hive in [HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE] {
        for view in [RRF_SUBKEY_WOW6464KEY, RRF_SUBKEY_WOW6432KEY] {
            for name in ["Install", "InstallPath", "InstallLocation"] {
                if let Some(value) = registry_string(hive, &key, name, view)? {
                    if !value.is_empty() {
                        candidates.push(PathBuf::from(value));
                    }
                }
            }
        }
    }
    candidates.push(known_folder(Folder::ProgramFiles)?.join("Tencent/QQNT"));
    select_qq_candidates(candidates)
}

fn select_qq_candidates(candidates: Vec<PathBuf>) -> Result<PathBuf> {
    let mut found: Vec<PathBuf> = Vec::new();
    for path in candidates {
        match fs::metadata(path.join("QQ.exe")) {
            Ok(metadata) if metadata.is_file() => {}
            Ok(_) => continue,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(format!("Inspect QQNT at {}: {error}", path.display())),
        }
        let path = std::path::absolute(&path)
            .map_err(|error| format!("Resolve QQNT directory {}: {error}", path.display()))?;
        let mut duplicate = false;
        for existing in &found {
            if windows_equal(existing.as_os_str(), path.as_os_str())? {
                duplicate = true;
                break;
            }
        }
        if !duplicate {
            found.push(path);
        }
    }
    match found.len() {
        1 => Ok(found.pop().unwrap()),
        0 => Err("QQNT was not found. Supply --qq-root with its installation directory.".into()),
        _ => Err(format!(
            "Multiple QQNT installations were found: {}. Supply --qq-root with the exact directory.",
            found
                .iter()
                .map(|path| path.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        )),
    }
}

fn registry_string(hive: HKEY, key: &[u16], name: &str, view: u32) -> Result<Option<OsString>> {
    let name = wide(OsStr::new(name))?;
    let flags = RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | view;
    let mut bytes = 0;
    let status = unsafe {
        RegGetValueW(
            hive,
            key.as_ptr(),
            name.as_ptr(),
            flags,
            null_mut(),
            null_mut(),
            &mut bytes,
        )
    };
    if matches!(status, ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND) {
        return Ok(None);
    }
    registry_status(status)?;
    let mut value = vec![0u16; (bytes as usize).div_ceil(2)];
    registry_status(unsafe {
        RegGetValueW(
            hive,
            key.as_ptr(),
            name.as_ptr(),
            flags,
            null_mut(),
            value.as_mut_ptr().cast(),
            &mut bytes,
        )
    })?;
    value.truncate(bytes as usize / 2);
    let length = value
        .iter()
        .position(|&unit| unit == 0)
        .unwrap_or(value.len());
    Ok(Some(OsString::from_wide(&value[..length])))
}

fn registry_status(status: u32) -> Result<()> {
    if status == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(format!(
            "Read Tencent QQNT registry value: {}",
            io::Error::from_raw_os_error(status as i32)
        ))
    }
}

pub fn assert_qq_stopped() -> Result<()> {
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot == INVALID_HANDLE_VALUE {
        return Err(windows_error("CreateToolhelp32Snapshot"));
    }
    let snapshot = unsafe { OwnedHandle::from_raw_handle(snapshot) };
    let mut entry: PROCESSENTRY32W = unsafe { zeroed() };
    entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
    let mut success = unsafe { Process32FirstW(snapshot.as_raw_handle(), &mut entry) };
    while success != 0 {
        let length = entry.szExeFile.iter().position(|&unit| unit == 0).unwrap();
        let name = OsString::from_wide(&entry.szExeFile[..length]);
        if windows_equal(&name, OsStr::new("QQ.exe"))?
            || windows_equal(&name, OsStr::new("QQNT.exe"))?
        {
            return Err("QQ is running. Close QQ before changing this installation.".into());
        }
        success = unsafe { Process32NextW(snapshot.as_raw_handle(), &mut entry) };
    }
    if unsafe { GetLastError() } != ERROR_NO_MORE_FILES {
        return Err(windows_error("Enumerate processes"));
    }
    Ok(())
}

pub fn replace_file(source: &Path, destination: &Path, backup: Option<&Path>) -> Result<()> {
    let source = wide(source.as_os_str())?;
    let destination = wide(destination.as_os_str())?;
    let backup = backup.map(|path| wide(path.as_os_str())).transpose()?;
    if unsafe {
        ReplaceFileW(
            destination.as_ptr(),
            source.as_ptr(),
            backup.as_ref().map_or(null(), |path| path.as_ptr()),
            0,
            null(),
            null(),
        )
    } == 0
    {
        return Err(windows_error("ReplaceFileW"));
    }
    Ok(())
}

pub fn unique_token() -> Result<String> {
    let mut id = unsafe { zeroed() };
    hresult("CoCreateGuid", unsafe { CoCreateGuid(&mut id) })?;
    Ok(format!(
        "{:08x}{:04x}{:04x}{}",
        id.data1,
        id.data2,
        id.data3,
        id.data4
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    ))
}

struct Apartment;

impl Apartment {
    fn initialize() -> Result<Self> {
        unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) }
            .ok()
            .map_err(|error| format!("Initialize shortcut COM apartment: {error}"))?;
        Ok(Self)
    }
}

impl Drop for Apartment {
    fn drop(&mut self) {
        unsafe { CoUninitialize() };
    }
}

fn shell_link() -> Result<IShellLinkW> {
    unsafe { CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER) }
        .map_err(|error| format!("Create ShellLink: {error}"))
}

pub fn create_shortcut(path: &Path, install: &Path, qq_root: &Path) -> Result<()> {
    let _apartment = Apartment::initialize()?;
    let link = shell_link()?;
    let fields = shortcut_fields(install, qq_root);
    let [target, arguments, directory, icon, description] = fields.text;
    let target = wide(&target)?;
    let arguments = wide(&arguments)?;
    let directory = wide(&directory)?;
    let icon = wide(&icon)?;
    let description = wide(&description)?;
    let path = wide(path.as_os_str())?;
    unsafe {
        link.SetPath(PCWSTR(target.as_ptr()))
            .and_then(|_| link.SetArguments(PCWSTR(arguments.as_ptr())))
            .and_then(|_| link.SetWorkingDirectory(PCWSTR(directory.as_ptr())))
            .and_then(|_| link.SetIconLocation(PCWSTR(icon.as_ptr()), 0))
            .and_then(|_| link.SetDescription(PCWSTR(description.as_ptr())))
            .and_then(|_| link.SetShowCmd(fields.show_command))
            .map_err(|error| format!("Configure shortcut: {error}"))?;
        let persist: IPersistFile = link
            .cast()
            .map_err(|error| format!("Query IPersistFile: {error}"))?;
        persist
            .Save(PCWSTR(path.as_ptr()), true)
            .map_err(|error| format!("Save shortcut: {error}"))?;
    }
    Ok(())
}

struct ShortcutFields {
    text: [OsString; 5],
    show_command: SHOW_WINDOW_CMD,
}

fn shortcut_fields(install: &Path, qq_root: &Path) -> ShortcutFields {
    ShortcutFields {
        text: [
            install.join("PhantomLoaderUI.exe").into_os_string(),
            OsString::new(),
            qq_root.as_os_str().to_owned(),
            qq_root.join("QQ.exe").into_os_string(),
            OsString::from("Launch QQNT with PhantomLoaderQQNT"),
        ],
        show_command: SHORTCUT_SHOW_NORMAL,
    }
}

fn load_shortcut(path: &Path) -> Result<IShellLinkW> {
    let link = shell_link()?;
    let persist: IPersistFile = link
        .cast()
        .map_err(|error| format!("Query IPersistFile: {error}"))?;
    let encoded = wide(path.as_os_str())?;
    unsafe { persist.Load(PCWSTR(encoded.as_ptr()), STGM_READ) }.map_err(|error| {
        format!(
            "An unrelated file occupies the shortcut destination {}: {error}",
            path.display()
        )
    })?;
    Ok(link)
}

pub fn shortcut_matches(path: &Path, install: &Path, qq_root: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(format!("Inspect shortcut {}: {error}", path.display())),
        Ok(metadata) if !metadata.is_file() || metadata.file_type().is_symlink() => {
            return Err(format!(
                "An unrelated file occupies the shortcut destination: {}",
                path.display()
            ));
        }
        Ok(_) => {}
    }
    let _apartment = Apartment::initialize()?;
    let link = load_shortcut(path)?;
    let mut actual: [Vec<u16>; 5] = std::array::from_fn(|_| vec![0; 32768]);
    let mut icon_index = 0;
    unsafe {
        link.GetPath(&mut actual[0], null_mut(), SLGP_RAWPATH.0 as u32)
            .and_then(|_| link.GetArguments(&mut actual[1]))
            .and_then(|_| link.GetWorkingDirectory(&mut actual[2]))
            .and_then(|_| link.GetIconLocation(&mut actual[3], &mut icon_index))
            .and_then(|_| link.GetDescription(&mut actual[4]))
            .map_err(|error| format!("Read shortcut fields {}: {error}", path.display()))?;
    }
    let expected = shortcut_fields(install, qq_root);
    let show_command = unsafe { link.GetShowCmd() }
        .map_err(|error| format!("Read shortcut show mode {}: {error}", path.display()))?;
    if icon_index != 0 || show_command != expected.show_command {
        return Ok(false);
    }
    for (index, (actual, expected)) in actual.iter().zip(expected.text).enumerate() {
        let length = actual.iter().position(|&unit| unit == 0).unwrap();
        let actual = OsString::from_wide(&actual[..length]);
        let equal = if matches!(index, 0 | 2 | 3) {
            path_equal(&actual, &expected)?
        } else {
            actual == expected
        };
        if !equal {
            return Ok(false);
        }
    }
    Ok(true)
}

pub fn validate_shortcut(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(format!("Inspect shortcut {}: {error}", path.display())),
        Ok(metadata) if !metadata.is_file() || metadata.file_type().is_symlink() => {
            return Err(format!(
                "An unrelated file occupies the shortcut destination: {}",
                path.display()
            ));
        }
        Ok(_) => {}
    }
    let _apartment = Apartment::initialize()?;
    let link = load_shortcut(path)?;
    let mut target = vec![0; 32768];
    unsafe { link.GetPath(&mut target, null_mut(), SLGP_RAWPATH.0 as u32) }
        .map_err(|error| format!("Read shortcut target {}: {error}", path.display()))?;
    if target[0] == 0 {
        return Err(format!(
            "An unrelated file occupies the shortcut destination: {}",
            path.display()
        ));
    }
    Ok(())
}

pub fn launch(
    injector: &Path,
    qq_root: &Path,
    payload: &Path,
    profile: &Path,
    captures: &Path,
    arguments: &[OsString],
) -> Result<u32> {
    let mut command = Command::new(injector);
    command
        .arg("-exe")
        .arg(qq_root.join("QQ.exe"))
        .arg("-payload")
        .arg(payload)
        .arg("-capture-directory")
        .arg(captures);
    if !arguments.is_empty() {
        command.arg("--").args(arguments);
    }
    let status = command
        .env("PHANTOMLOADERQQNT_PROFILE", profile)
        .current_dir(qq_root)
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .map_err(|error| format!("Run QQNT launcher {}: {error}", injector.display()))?;
    let code = status
        .code()
        .ok_or_else(|| "The QQNT launcher did not return an exit code.".to_string())?
        as u32;
    if code == 0 || platform::incident::needs_report(code) {
        Ok(code)
    } else {
        Err(format!(
            "The QQNT launcher or monitored process failed with exit code 0x{code:08X}."
        ))
    }
}

pub fn show_error(message: &str) {
    message_box(message, MB_ICONERROR);
}

pub fn show_info(message: &str) {
    message_box(message, MB_ICONINFORMATION);
}

fn message_box(message: &str, icon: u32) {
    let message: Vec<_> = message
        .encode_utf16()
        .filter(|&unit| unit != 0)
        .chain([0])
        .collect();
    let title: Vec<_> = "PhantomLoaderQQNT".encode_utf16().chain([0]).collect();
    unsafe { MessageBoxW(null_mut(), message.as_ptr(), title.as_ptr(), MB_OK | icon) };
}

pub fn is_elevated() -> Result<bool> {
    let mut token = null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(windows_error("OpenProcessToken"));
    }
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    let mut elevation = TOKEN_ELEVATION::default();
    let mut bytes = 0;
    if unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenElevation,
            (&mut elevation as *mut TOKEN_ELEVATION).cast(),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut bytes,
        )
    } == 0
    {
        return Err(windows_error("GetTokenInformation(TokenElevation)"));
    }
    Ok(elevation.TokenIsElevated != 0)
}

pub fn elevate(arguments: &[OsString]) -> Result<u32> {
    let _apartment = Apartment::initialize()?;
    let executable =
        std::env::current_exe().map_err(|error| format!("Locate current executable: {error}"))?;
    let executable = wide(executable.as_os_str())?;
    let directory =
        std::env::current_dir().map_err(|error| format!("Read current directory: {error}"))?;
    let directory = wide(directory.as_os_str())?;
    let parameters = parameter_string(arguments)?;
    let verb = wide(OsStr::new("runas"))?;
    let mut execute: SHELLEXECUTEINFOW = unsafe { zeroed() };
    execute.cbSize = size_of::<SHELLEXECUTEINFOW>() as u32;
    execute.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_NO_CONSOLE;
    execute.lpVerb = verb.as_ptr();
    execute.lpFile = executable.as_ptr();
    execute.lpParameters = parameters.as_ptr();
    execute.lpDirectory = directory.as_ptr();
    execute.nShow = SW_SHOWNORMAL;
    if unsafe { ShellExecuteExW(&mut execute) } == 0 {
        return Err(windows_error("Elevate PhantomLoaderQQNT"));
    }
    let process = unsafe { OwnedHandle::from_raw_handle(execute.hProcess) };
    if unsafe { WaitForSingleObject(process.as_raw_handle(), INFINITE) } != WAIT_OBJECT_0 {
        return Err(windows_error("Wait for elevated PhantomLoaderQQNT"));
    }
    let mut code = 0;
    if unsafe { GetExitCodeProcess(process.as_raw_handle(), &mut code) } == 0 {
        return Err(windows_error("Get elevated exit code"));
    }
    Ok(code)
}

fn parameter_string(arguments: &[OsString]) -> Result<Vec<u16>> {
    let mut command = Vec::new();
    for (index, argument) in arguments.iter().enumerate() {
        let argument = wide(argument)?;
        if index != 0 {
            command.push(b' ' as u16);
        }
        command.push(b'"' as u16);
        let mut backslashes = 0;
        for &unit in &argument[..argument.len() - 1] {
            match unit {
                92 => backslashes += 1,
                34 => {
                    command.extend(std::iter::repeat_n(92, backslashes * 2 + 1));
                    command.push(unit);
                    backslashes = 0;
                }
                _ => {
                    command.extend(std::iter::repeat_n(92, backslashes));
                    command.push(unit);
                    backslashes = 0;
                }
            }
        }
        command.extend(std::iter::repeat_n(92, backslashes * 2));
        command.push(b'"' as u16);
    }
    command.push(0);
    Ok(command)
}

fn wide(value: &OsStr) -> Result<Vec<u16>> {
    let mut value: Vec<_> = value.encode_wide().collect();
    if value.contains(&0) {
        return Err("A path or argument contains a NUL character.".into());
    }
    value.push(0);
    Ok(value)
}

fn windows_equal(left: &OsStr, right: &OsStr) -> Result<bool> {
    let left: Vec<_> = left.encode_wide().collect();
    let right: Vec<_> = right.encode_wide().collect();
    let compared = unsafe {
        CompareStringOrdinal(
            left.as_ptr(),
            left.len() as i32,
            right.as_ptr(),
            right.len() as i32,
            1,
        )
    };
    if compared == 0 {
        Err(windows_error("CompareStringOrdinal"))
    } else {
        Ok(compared == CSTR_EQUAL)
    }
}

fn long_path_name(path: &OsStr) -> Option<OsString> {
    let input = wide(path).ok()?;
    let mut output = vec![0u16; 32768];
    let length =
        unsafe { GetLongPathNameW(input.as_ptr(), output.as_mut_ptr(), output.len() as u32) };
    if length == 0 || length as usize >= output.len() {
        return None;
    }
    output.truncate(length as usize);
    Some(OsString::from_wide(&output))
}

fn path_equal(left: &OsStr, right: &OsStr) -> Result<bool> {
    if windows_equal(left, right)? {
        return Ok(true);
    }
    match (long_path_name(left), long_path_name(right)) {
        (Some(left), Some(right)) => windows_equal(&left, &right),
        _ => Ok(false),
    }
}

fn hresult(operation: &str, status: i32) -> Result<()> {
    if status < 0 {
        Err(format!(
            "{operation} failed with HRESULT 0x{:08X}.",
            status as u32
        ))
    } else {
        Ok(())
    }
}

fn windows_error(operation: &str) -> String {
    format!("{operation}: {}", io::Error::last_os_error())
}

struct RetainedImage {
    volume: u64,
    id: [u8; 16],
}

static CURRENT_IMAGE: OnceLock<Result<RetainedImage>> = OnceLock::new();

/// Retain image identity before the installation directory can be renamed.
pub fn retain_current_image() -> Result<()> {
    current_image().map(|_| ())
}

fn current_image() -> Result<&'static RetainedImage> {
    CURRENT_IMAGE
        .get_or_init(|| {
            let executable = std::env::current_exe()
                .map_err(|error| format!("Locate current executable: {error}"))?;
            let file = File::open(&executable).map_err(|error| {
                format!(
                    "Retain current executable {}: {error}",
                    executable.display()
                )
            })?;
            let (volume, id) = file_identity(&file)?;
            Ok(RetainedImage { volume, id })
        })
        .as_ref()
        .map_err(Clone::clone)
}

fn file_identity(file: &File) -> Result<(u64, [u8; 16])> {
    let mut identity: FILE_ID_INFO = unsafe { zeroed() };
    if unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileIdInfo,
            (&mut identity as *mut FILE_ID_INFO).cast(),
            size_of::<FILE_ID_INFO>() as u32,
        )
    } == 0
    {
        return Err(windows_error("Read executable file identity"));
    }
    Ok((identity.VolumeSerialNumber, identity.FileId.Identifier))
}

pub fn is_current_install(path: &Path) -> Result<bool> {
    let image = current_image()?;
    let executable = path.join("PhantomLoader.exe");
    match File::open(&executable) {
        Ok(file) => Ok(file_identity(&file)? == (image.volume, image.id)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(format!(
            "Open installed executable {}: {error}",
            executable.display()
        )),
    }
}

pub fn remove_retired_install(path: &Path) -> Result<()> {
    let executable = path.join("PhantomLoader.exe");
    if !is_current_install(path)? {
        return fs::remove_dir_all(path)
            .map_err(|error| format!("Remove retired installation {}: {error}", path.display()));
    }
    let path = std::path::absolute(path)
        .map_err(|error| format!("Resolve retired installation {}: {error}", path.display()))?;
    let temporary = std::env::temp_dir();
    let helper = temporary.join(format!("PhantomLoaderQQNT-cleanup-{}.exe", unique_token()?));
    let event_name = cleanup_event(&helper)?;
    let event = unsafe { CreateEventW(null(), 1, 0, event_name.as_ptr()) };
    if event.is_null() {
        return Err(windows_error("Create cleanup readiness event"));
    }
    let event = unsafe { OwnedHandle::from_raw_handle(event) };
    fs::copy(&executable, &helper)
        .map_err(|error| format!("Copy native cleanup helper {}: {error}", helper.display()))?;
    let child = match Command::new(&helper)
        .arg("--cleanup-retired")
        .arg(&path)
        .arg("--wait-pid")
        .arg(std::process::id().to_string())
        .current_dir(&temporary)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
    {
        Ok(child) => child,
        Err(error) => {
            fs::remove_file(&helper).map_err(|cleanup| {
                format!(
                    "Start native cleanup helper: {error}. Remove unstarted helper {}: {cleanup}",
                    helper.display()
                )
            })?;
            return Err(format!("Start native cleanup helper: {error}"));
        }
    };
    let handles = [event.as_raw_handle(), child.as_raw_handle()];
    match unsafe { WaitForMultipleObjects(handles.len() as u32, handles.as_ptr(), 0, INFINITE) } {
        WAIT_OBJECT_0 => Ok(()),
        value if value == WAIT_OBJECT_0 + 1 => {
            let mut code = 0;
            if unsafe { GetExitCodeProcess(child.as_raw_handle(), &mut code) } == 0 {
                return Err(windows_error("Read cleanup helper exit code"));
            }
            Err(format!(
                "The native cleanup helper stopped before becoming ready (exit code 0x{code:08X}). Installation retained: {}",
                path.display()
            ))
        }
        _ => Err(windows_error("Wait for native cleanup helper readiness")),
    }
}

pub fn cleanup_retired_install(path: &Path, wait_pid: u32) -> Result<()> {
    let parent = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, wait_pid) };
    if parent.is_null() {
        return Err(windows_error("Open uninstall process"));
    }
    let parent = unsafe { OwnedHandle::from_raw_handle(parent) };
    let executable =
        std::env::current_exe().map_err(|error| format!("Locate cleanup helper: {error}"))?;
    let event_name = cleanup_event(&executable)?;
    let event = unsafe { OpenEventW(EVENT_MODIFY_STATE, 0, event_name.as_ptr()) };
    if event.is_null() {
        return Err(windows_error("Open cleanup readiness event"));
    }
    let event = unsafe { OwnedHandle::from_raw_handle(event) };
    if unsafe { SetEvent(event.as_raw_handle()) } == 0 {
        return Err(windows_error("Signal cleanup readiness"));
    }
    if unsafe { WaitForSingleObject(parent.as_raw_handle(), INFINITE) } != WAIT_OBJECT_0 {
        return Err(windows_error("Wait for uninstall process exit"));
    }
    fs::remove_dir_all(path)
        .map_err(|error| format!("Remove retired installation {}: {error}", path.display()))
}

fn cleanup_event(executable: &Path) -> Result<Vec<u16>> {
    let mut name = OsString::from(r"Local\");
    name.push(executable.file_stem().unwrap());
    wide(&name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::{
        Foundation::LocalFree, Storage::FileSystem::GetShortPathNameW,
        UI::Shell::CommandLineToArgvW,
    };

    #[test]
    fn elevation_parameters_round_trip_through_windows_parser() {
        let mut arguments: Vec<OsString> = [
            "",
            "install",
            "--profile-directory",
            r"D:\用户 数据\profile\",
            r#"embedded\"quote"#,
            r"plain\backslash",
            r"trailing\\",
            "$(literal) & %literal%",
        ]
        .into_iter()
        .map(OsString::from)
        .collect();
        arguments.push(OsString::from_wide(&[0xd800, 0x20, 0xdc00]));
        let mut command: Vec<_> = "PhantomLoader.exe ".encode_utf16().collect();
        command.extend(parameter_string(&arguments).unwrap());
        let mut count = 0;
        let parsed = unsafe { CommandLineToArgvW(command.as_ptr(), &mut count) };
        assert!(!parsed.is_null());
        let actual: Vec<_> = unsafe {
            std::slice::from_raw_parts(parsed, count as usize)
                .iter()
                .skip(1)
                .map(|&argument| {
                    let mut length = 0;
                    while *argument.add(length) != 0 {
                        length += 1;
                    }
                    OsString::from_wide(std::slice::from_raw_parts(argument, length))
                })
                .collect()
        };
        unsafe { LocalFree(parsed.cast()) };
        assert_eq!(actual, arguments);
    }

    #[test]
    fn shortcut_path_comparison_resolves_eight_dot_three_names() {
        let root = std::env::temp_dir().join(format!(
            "PhantomLoaderQQNT-long-path-{}",
            unique_token().unwrap()
        ));
        let long = root.join("A Long Directory Name For Short Alias");
        fs::create_dir_all(&long).unwrap();
        let input = wide(long.as_os_str()).unwrap();
        let mut buffer = vec![0u16; 32768];
        let length =
            unsafe { GetShortPathNameW(input.as_ptr(), buffer.as_mut_ptr(), buffer.len() as u32) };
        let short = if length > 0 && (length as usize) < buffer.len() {
            OsString::from_wide(&buffer[..length as usize])
        } else {
            long.as_os_str().to_owned()
        };
        assert!(path_equal(long.as_os_str(), &short).unwrap());
        assert!(path_equal(&short, long.as_os_str()).unwrap());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn shortcut_round_trip_checks_fields_and_rejects_unrelated_files() {
        let root = std::env::temp_dir().join(format!(
            "PhantomLoaderQQNT-shortcut-{}",
            unique_token().unwrap()
        ));
        let install = root.join("安装 程序");
        let qq_root = root.join("QQ 应用");
        fs::create_dir_all(&install).unwrap();
        fs::create_dir(&qq_root).unwrap();
        fs::write(install.join("PhantomLoaderUI.exe"), []).unwrap();
        fs::write(qq_root.join("QQ.exe"), []).unwrap();
        let shortcut = root.join("QQNT 快捷方式.lnk");
        assert!(!shortcut_matches(&shortcut, &install, &qq_root).unwrap());
        create_shortcut(&shortcut, &install, &qq_root).unwrap();
        validate_shortcut(&shortcut).unwrap();
        assert!(shortcut_matches(&shortcut, &install, &qq_root).unwrap());
        assert!(!shortcut_matches(&shortcut, &root, &qq_root).unwrap());
        {
            let _apartment = Apartment::initialize().unwrap();
            let link = load_shortcut(&shortcut).unwrap();
            let path = wide(shortcut.as_os_str()).unwrap();
            unsafe {
                assert_eq!(link.GetShowCmd().unwrap(), SHORTCUT_SHOW_NORMAL);
                let mut target = vec![0; 32768];
                link.GetPath(&mut target, null_mut(), SLGP_RAWPATH.0 as u32)
                    .unwrap();
                let length = target.iter().position(|&unit| unit == 0).unwrap();
                assert!(
                    path_equal(
                        &OsString::from_wide(&target[..length]),
                        install.join("PhantomLoaderUI.exe").as_os_str()
                    )
                    .unwrap()
                );
                let mut arguments = [0; 2];
                link.GetArguments(&mut arguments).unwrap();
                assert_eq!(arguments[0], 0);
                link.SetShowCmd(windows::Win32::UI::WindowsAndMessaging::SW_SHOWMINNOACTIVE)
                    .unwrap();
                link.cast::<IPersistFile>()
                    .unwrap()
                    .Save(PCWSTR(path.as_ptr()), true)
                    .unwrap();
            }
        }
        assert!(!shortcut_matches(&shortcut, &install, &qq_root).unwrap());
        create_shortcut(&shortcut, &install, &qq_root).unwrap();

        {
            let _apartment = Apartment::initialize().unwrap();
            let link = load_shortcut(&shortcut).unwrap();
            let arguments = wide(OsStr::new("launch")).unwrap();
            let path = wide(shortcut.as_os_str()).unwrap();
            unsafe {
                link.SetArguments(PCWSTR(arguments.as_ptr())).unwrap();
                link.cast::<IPersistFile>()
                    .unwrap()
                    .Save(PCWSTR(path.as_ptr()), true)
                    .unwrap();
            }
        }
        assert!(!shortcut_matches(&shortcut, &install, &qq_root).unwrap());
        let unrelated = root.join("occupied.lnk");
        fs::write(&unrelated, b"unrelated user file").unwrap();
        assert!(validate_shortcut(&unrelated).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn discovery_returns_normal_paths_deduplicates_case_and_refuses_ambiguity() {
        use std::path::{Component, Prefix};

        let root = std::env::temp_dir().join(format!(
            "PhantomLoaderQQNT-discovery-{}",
            unique_token().unwrap()
        ));
        let first = root.join("QQ");
        let second = root.join("QQ-other");
        fs::create_dir_all(&first).unwrap();
        fs::write(first.join("QQ.exe"), []).unwrap();
        let selected = select_qq_candidates(vec![first.join("."), root.join("qq")]).unwrap();
        assert!(matches!(
            selected.components().next(),
            Some(Component::Prefix(prefix)) if matches!(prefix.kind(), Prefix::Disk(_) | Prefix::UNC(_, _))
        ));
        fs::create_dir(&second).unwrap();
        fs::write(second.join("QQ.exe"), []).unwrap();
        assert!(select_qq_candidates(vec![first, second]).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn discovery_comparison_uses_windows_unicode_case_rules() {
        assert!(windows_equal(OsStr::new(r"C:\应用\Äpfel"), OsStr::new(r"c:\应用\äPFEL")).unwrap());
        assert!(!windows_equal(OsStr::new(r"C:\QQNT"), OsStr::new(r"C:\QQNT-other")).unwrap());
    }
}
