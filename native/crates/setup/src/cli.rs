// SPDX-FileCopyrightText: 2026 movblock
// SPDX-License-Identifier: LGPL-3.0-or-later

use crate::Result;
use std::{collections::HashSet, ffi::OsString, path::PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command {
    Install,
    Uninstall,
    Launch,
    VerifyBundle,
}

#[derive(Debug)]
pub struct Options {
    pub command: Command,
    pub bundle_directory: Option<PathBuf>,
    pub qq_root: Option<PathBuf>,
    pub install_directory: Option<PathBuf>,
    pub profile_directory: Option<PathBuf>,
    pub desktop_directory: Option<PathBuf>,
    pub check_only: bool,
    pub show_error_dialog: bool,
    pub elevate: bool,
}

pub enum Parsed {
    Run(Options),
    Help,
    Version,
    ProfileHash,
}

pub const HELP: &str = "PhantomLoaderQQNT native setup

Usage: PhantomLoader.exe <install|uninstall|launch|verify-bundle> [options]

  install          Install or replace the platform, preserving profile data
  uninstall        Restore QQ and remove owned platform files
  launch           Verify the installation and start QQ
  verify-bundle    Verify the extracted release inventory

  --qq-root <path>             QQNT installation directory
  --install-directory <path>   Platform runtime directory
  --profile-directory <path>   Existing or new plugin profile (install)
  --desktop-directory <path>   Shortcut directory (install)
  --bundle-directory <path>    Extracted bundle (install/verify-bundle)
  --check-only                Validate without changing files or starting QQ
  --elevate                   Request administrator access through Windows UAC
  --show-error-dialog         Show failures in a Windows dialog
  --help                      Show this help
  --version                   Show the platform version

Paths must be absolute. With no arguments, setup installs with Windows UAC.
";

pub fn parse(arguments: impl IntoIterator<Item = OsString>) -> Result<Parsed> {
    let mut arguments = arguments.into_iter();
    let first = arguments.next();
    let command = match first.as_deref().and_then(|s| s.to_str()) {
        None if first.is_none() => Command::Install,
        Some("install") => Command::Install,
        Some("uninstall") => Command::Uninstall,
        Some("launch") => Command::Launch,
        Some("verify-bundle") => Command::VerifyBundle,
        Some("--help" | "-h") => return Ok(Parsed::Help),
        Some("--version") => return Ok(Parsed::Version),
        Some("--profile-hash") => return Ok(Parsed::ProfileHash),
        _ => {
            return Err("Expected install, uninstall, launch, or verify-bundle; use --help".into());
        }
    };
    let mut options = Options {
        command,
        bundle_directory: None,
        qq_root: None,
        install_directory: None,
        profile_directory: None,
        desktop_directory: None,
        check_only: false,
        show_error_dialog: first.is_none(),
        elevate: first.is_none(),
    };
    let mut seen = HashSet::new();
    while let Some(argument) = arguments.next() {
        let flag = argument.to_str().ok_or("Option names must be Unicode")?;
        if !seen.insert(flag.to_owned()) {
            return Err(format!("Duplicate option: {flag}"));
        }
        match flag {
            "--help" | "-h" => return Ok(Parsed::Help),
            "--check-only" => options.check_only = true,
            "--show-error-dialog" => options.show_error_dialog = true,
            "--elevate" => options.elevate = true,
            "--qq-root"
            | "--install-directory"
            | "--profile-directory"
            | "--desktop-directory"
            | "--bundle-directory" => {
                let value = arguments
                    .next()
                    .ok_or_else(|| format!("Missing path for {flag}"))?;
                if value.is_empty() || value.to_string_lossy().starts_with("--") {
                    return Err(format!("Missing path for {flag}"));
                }
                let path = Some(PathBuf::from(value));
                match flag {
                    "--qq-root" => options.qq_root = path,
                    "--install-directory" => options.install_directory = path,
                    "--profile-directory" => options.profile_directory = path,
                    "--desktop-directory" => options.desktop_directory = path,
                    _ => options.bundle_directory = path,
                }
            }
            _ => return Err(format!("Unknown option: {flag}")),
        }
    }
    if options.command != Command::Install
        && (options.profile_directory.is_some() || options.desktop_directory.is_some())
    {
        return Err("Profile and desktop overrides apply to install".into());
    }
    if !matches!(options.command, Command::Install | Command::VerifyBundle)
        && options.bundle_directory.is_some()
    {
        return Err("Bundle directory applies to install and verify-bundle".into());
    }
    if options.command == Command::VerifyBundle
        && (options.qq_root.is_some() || options.install_directory.is_some())
    {
        return Err("verify-bundle accepts only a bundle directory".into());
    }
    if options.elevate && options.command == Command::Launch {
        return Err(
            "Launch QQ as your normal user; elevation applies to installation and removal".into(),
        );
    }
    Ok(Parsed::Run(options))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn args(values: &[&str]) -> Vec<OsString> {
        values.iter().map(OsString::from).collect()
    }
    #[test]
    fn path_arguments_preserve_spaces_and_unicode() {
        let Parsed::Run(options) = parse(args(&[
            "install",
            "--profile-directory",
            r"D:\资料\Alice's plugins",
            "--check-only",
        ]))
        .unwrap() else {
            panic!()
        };
        assert_eq!(
            options.profile_directory.unwrap(),
            PathBuf::from(r"D:\资料\Alice's plugins")
        );
        assert!(options.check_only);
    }
    #[test]
    fn malformed_and_inapplicable_options_are_rejected() {
        for arguments in [
            vec!["install", "--qq-root"],
            vec!["install", "--qq-root", "--check-only"],
            vec!["launch", "--profile-directory", r"D:\data"],
            vec!["uninstall", "--bundle-directory", r"D:\bundle"],
            vec!["launch", "--check-only", "--check-only"],
            vec!["launch", "--elevate"],
        ] {
            assert!(parse(args(&arguments)).is_err(), "{arguments:?}");
        }
    }
}
