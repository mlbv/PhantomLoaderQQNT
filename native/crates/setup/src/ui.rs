// SPDX-FileCopyrightText: 2026 movblock
// SPDX-License-Identifier: LGPL-3.0-or-later

#![windows_subsystem = "windows"]

use std::{os::windows::process::CommandExt, process::Command};
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

fn launch() -> phantomloader_setup::Result<()> {
    let executable =
        std::env::current_exe().map_err(|error| format!("Locate PhantomLoaderQQNT: {error}"))?;
    let directory = executable.parent().unwrap();
    Command::new(directory.join("PhantomLoader.exe"))
        .args(["launch", "--show-error-dialog", "--install-directory"])
        .arg(directory)
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .map_err(|error| format!("Start PhantomLoaderQQNT: {error}"))?;
    Ok(())
}

fn main() {
    if let Err(error) = launch() {
        phantomloader_setup::os::show_error(&error);
        std::process::exit(1);
    }
}
