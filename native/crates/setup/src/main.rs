// SPDX-FileCopyrightText: 2026 movblock
// SPDX-License-Identifier: LGPL-3.0-or-later

use phantomloader_setup::{
    Result,
    cli::{self, Parsed},
    os,
};
use std::ffi::OsString;

fn execute(arguments: &[OsString]) -> Result<u32> {
    if arguments
        .first()
        .is_some_and(|argument| argument == "--cleanup-retired")
    {
        if arguments.len() != 4 || arguments[2] != "--wait-pid" {
            return Err("Invalid retired-install cleanup arguments".into());
        }
        let pid = arguments[3]
            .to_str()
            .ok_or("Invalid process ID")?
            .parse()
            .map_err(|_| "Invalid process ID")?;
        os::cleanup_retired_install(std::path::Path::new(&arguments[1]), pid)?;
        return Ok(0);
    }
    let options = match cli::parse(arguments.iter().cloned())? {
        Parsed::Help => {
            println!("{}", cli::HELP);
            return Ok(0);
        }
        Parsed::Version => {
            println!("PhantomLoaderQQNT {}", env!("CARGO_PKG_VERSION"));
            return Ok(0);
        }
        Parsed::ProfileHash => {
            println!("{}", platform::profile::PROFILE_SHA256);
            return Ok(0);
        }
        Parsed::Run(options) => options,
    };
    if options.elevate && !options.check_only && !os::is_elevated()? {
        let mut elevated: Vec<OsString> = if arguments.is_empty() {
            vec!["install".into(), "--show-error-dialog".into()]
        } else {
            arguments
                .iter()
                .filter(|argument| *argument != "--elevate")
                .cloned()
                .collect()
        };
        if options.command == cli::Command::Install {
            if options.qq_root.is_none() {
                elevated.extend(["--qq-root".into(), os::discover_qq()?.into_os_string()]);
            }
            if !options.portable {
                if options.profile_directory.is_none() {
                    elevated.extend([
                        "--profile-directory".into(),
                        os::default_profile_directory()?.into_os_string(),
                    ]);
                }
                if options.desktop_directory.is_none() {
                    elevated.extend([
                        "--desktop-directory".into(),
                        os::known_folder(os::Folder::Desktop)?.into_os_string(),
                    ]);
                }
            }
        }
        return os::elevate(&elevated);
    }
    let result = phantomloader_setup::run(&options);
    if result.is_ok()
        && options.show_error_dialog
        && matches!(
            options.command,
            cli::Command::Install | cli::Command::Update
        )
        && !options.check_only
    {
        if options.command == cli::Command::Update {
            os::show_info("PhantomLoaderQQNT update completed. The existing profile was retained.");
        } else if options.portable {
            os::show_info(
                "Portable PhantomLoaderQQNT installation completed. Start QQ with PhantomLoader.exe launch from the installed runtime.",
            );
        } else {
            os::show_info(
                "PhantomLoaderQQNT installation completed. Start QQ with the QQNT (PhantomLoader) desktop shortcut.",
            );
        }
    }
    result
}

fn main() {
    let arguments: Vec<OsString> = std::env::args_os().skip(1).collect();
    let dialogs = arguments.is_empty()
        || arguments
            .iter()
            .any(|argument| argument == "--show-error-dialog");
    let code = match execute(&arguments) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("PhantomLoaderQQNT: {error}");
            if dialogs {
                os::show_error(&error);
            }
            1
        }
    };
    std::process::exit(code as i32);
}
