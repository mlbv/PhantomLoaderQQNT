// SPDX-FileCopyrightText: 2026 movblock
// SPDX-License-Identifier: LGPL-3.0-or-later

use crate::Result;
use std::{
    collections::HashSet,
    ffi::OsString,
    path::{Path, PathBuf},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command {
    Install,
    Update,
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
    pub portable: bool,
    pub check_only: bool,
    pub show_error_dialog: bool,
    pub elevate: bool,
    pub qq_arguments: Vec<OsString>,
}

pub enum Parsed {
    Run(Options),
    Help,
    Version,
    ProfileHash,
}

pub const HELP: &str = "PhantomLoaderQQNT native setup

Usage:
  PhantomLoader.exe <install|update|uninstall|launch|verify-bundle> [options]
  PhantomLoader.exe <QQNT-path> [QQ arguments...]

  install          Install or replace the platform, preserving profile data
  update           Replace an existing installation and preserve its profile
  uninstall        Restore QQ and remove owned platform files
  launch           Verify the installation and start QQ
  verify-bundle    Verify the extracted release inventory

  --qq-root <path>             QQNT installation directory or QQ.exe path
  --install-directory <path>   Platform runtime directory
  --profile-directory <path>   Existing or new plugin profile (install)
  --desktop-directory <path>   Shortcut directory (install)
  --bundle-directory <path>    Extracted bundle (install/verify-bundle)
  --portable                   Portable layout beneath the QQNT root (install/update)
  --check-only                 Validate without changing files or starting QQ
  --elevate                    Request administrator access through Windows UAC
  --show-error-dialog          Show failures in a Windows dialog
  --help                       Show this help
  --version                    Show the platform version

Pass QQ arguments after -- with launch, or after the QQNT path. Paths must be
absolute. With no arguments, setup installs with Windows UAC. Portable installs
place the runtime in PhantomLoaderQQNT and the profile in PhantomLoaderQQNT-data
beneath the QQNT root, so the copied installation works from any drive or PC.
Run update from the extracted replacement bundle; existing portable mode is
inferred, and --portable only requires the existing installation to be portable.
";

fn defaults(command: Command, default_install: bool) -> Options {
    Options {
        command,
        bundle_directory: None,
        qq_root: None,
        install_directory: None,
        profile_directory: None,
        desktop_directory: None,
        portable: false,
        check_only: false,
        show_error_dialog: default_install,
        elevate: default_install,
        qq_arguments: Vec::new(),
    }
}

pub fn parse(arguments: impl IntoIterator<Item = OsString>) -> Result<Parsed> {
    let mut arguments = arguments.into_iter();
    let first = arguments.next();
    let default_install = first.is_none();
    let command = match first.as_deref().and_then(|s| s.to_str()) {
        None => Command::Install,
        Some("install") => Command::Install,
        Some("update") => Command::Update,
        Some("uninstall") => Command::Uninstall,
        Some("launch") => Command::Launch,
        Some("verify-bundle") => Command::VerifyBundle,
        Some("--help" | "-h") => return Ok(Parsed::Help),
        Some("--version") => return Ok(Parsed::Version),
        Some("--profile-hash") => return Ok(Parsed::ProfileHash),
        Some(text) if Path::new(text).is_absolute() => {
            let mut options = defaults(Command::Launch, false);
            options.qq_root = Some(PathBuf::from(first.unwrap()));
            let remaining: Vec<OsString> = arguments.collect();
            options.qq_arguments = match remaining.split_first() {
                Some((delimiter, rest)) if delimiter == "--" => rest.to_vec(),
                _ => remaining,
            };
            return Ok(Parsed::Run(options));
        }
        _ => {
            return Err(
                "Expected install, update, uninstall, launch, verify-bundle, or an absolute QQNT path; use --help"
                    .into(),
            );
        }
    };
    let mut options = defaults(command, default_install);
    let mut seen = HashSet::new();
    while let Some(argument) = arguments.next() {
        let flag = argument.to_str().ok_or("Option names must be Unicode")?;
        if flag == "--" {
            if options.command != Command::Launch {
                return Err("QQ arguments apply to launch".into());
            }
            options.qq_arguments.extend(arguments);
            break;
        }
        if !seen.insert(flag.to_owned()) {
            return Err(format!("Duplicate option: {flag}"));
        }
        match flag {
            "--help" | "-h" => return Ok(Parsed::Help),
            "--check-only" => options.check_only = true,
            "--show-error-dialog" => options.show_error_dialog = true,
            "--elevate" => options.elevate = true,
            "--portable" => options.portable = true,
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
    if options.portable && !matches!(options.command, Command::Install | Command::Update) {
        return Err("Portable mode applies to install and update".into());
    }
    if options.portable
        && (options.install_directory.is_some()
            || options.profile_directory.is_some()
            || options.desktop_directory.is_some())
    {
        return Err(
            "Portable mode uses fixed runtime and profile directories beneath the QQNT root; omit those directory options"
                .into(),
        );
    }
    if options.command != Command::Install
        && (options.profile_directory.is_some() || options.desktop_directory.is_some())
    {
        return Err("Profile and desktop overrides apply to install".into());
    }
    if !matches!(
        options.command,
        Command::Install | Command::Update | Command::VerifyBundle
    ) && options.bundle_directory.is_some()
    {
        return Err("Bundle directory applies to install, update and verify-bundle".into());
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
    fn direct_launch_and_explicit_arguments_forward_qq_options() {
        let Parsed::Run(options) =
            parse(args(&[r"D:\Tencent\QQNT", "--no-sandbox", "--lang", "zh"])).unwrap()
        else {
            panic!()
        };
        assert_eq!(options.command, Command::Launch);
        assert_eq!(options.qq_root.unwrap(), PathBuf::from(r"D:\Tencent\QQNT"));
        assert_eq!(
            options.qq_arguments,
            [
                OsString::from("--no-sandbox"),
                OsString::from("--lang"),
                OsString::from("zh")
            ]
        );
        let Parsed::Run(options) = parse(args(&[
            "launch",
            "--qq-root",
            r"D:\Tencent\QQNT",
            "--",
            "--no-sandbox",
        ]))
        .unwrap() else {
            panic!()
        };
        assert_eq!(options.qq_arguments, [OsString::from("--no-sandbox")]);
    }
    #[test]
    fn portable_install_accepts_only_install_options() {
        let Parsed::Run(options) = parse(args(&[
            "install",
            "--portable",
            "--qq-root",
            r"D:\Tencent\QQNT",
            "--check-only",
        ]))
        .unwrap() else {
            panic!()
        };
        assert!(options.portable);
        assert!(options.check_only);
        let Parsed::Run(options) = parse(args(&[
            "update",
            "--portable",
            "--qq-root",
            r"D:\Tencent\QQNT",
            "--check-only",
        ]))
        .unwrap() else {
            panic!()
        };
        assert_eq!(options.command, Command::Update);
        assert!(options.portable);
        for arguments in [
            vec!["install", "--portable", "--profile-directory", r"D:\data"],
            vec!["update", "--portable", "--install-directory", r"D:\runtime"],
            vec!["launch", "--portable"],
            vec!["verify-bundle", "--portable"],
            vec!["uninstall", "--portable"],
        ] {
            assert!(parse(args(&arguments)).is_err(), "{arguments:?}");
        }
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
            vec!["install", "--", "--qq-argument"],
            vec!["update", "--profile-directory", r"D:\data"],
            vec!["update", "--bundle-directory"],
        ] {
            assert!(parse(args(&arguments)).is_err(), "{arguments:?}");
        }
    }
}
