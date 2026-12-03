// SPDX-FileCopyrightText: 2026 movblock
// SPDX-License-Identifier: LGPL-3.0-or-later

use std::{
    ffi::OsStr,
    path::{Path, PathBuf},
    ptr::{null, null_mut},
};
use windows_sys::Win32::UI::{
    Shell::ShellExecuteW,
    WindowsAndMessaging::{
        IDYES, MB_DEFBUTTON2, MB_ICONERROR, MB_ICONINFORMATION, MB_OK, MB_SETFOREGROUND, MB_YESNO,
        MESSAGEBOX_STYLE, MessageBoxW, SW_SHOWNORMAL,
    },
};

use crate::{
    Result,
    incident::{IncidentReport, ProcessIncident, checked_directory},
    process::{SuspendedProcess, wide, windows_error},
};

const TITLE: &str = "PhantomLoaderQQNT incident";
const DISCLOSURE: &str = "The GitHub issue and any attachment will be public. The raw sample may itself contain sensitive data; review it before attaching. GitHub requires you to attach the ZIP manually and submit the issue. Nothing is uploaded automatically.";

pub struct Reporter {
    capture_directory: PathBuf,
}

impl Reporter {
    pub fn configure(capture_directory: &Path) -> Result<Self> {
        Ok(Self {
            capture_directory: checked_directory(capture_directory)?,
        })
    }

    pub fn report(&self, process: &SuspendedProcess, exit_code: u32) {
        if !should_report(exit_code) {
            return;
        }
        if let Err(error) = self.present(process, exit_code) {
            eprintln!("Capture reporter: {error}");
            let _ = dialog(
                &format!(
                    "The local capture report could not be completed.\n\n{error}\n\nOriginal capture files are kept in place."
                ),
                MB_OK | MB_ICONERROR,
            );
        }
    }

    fn present(&self, process: &SuspendedProcess, exit_code: u32) -> Result<()> {
        let (started_filetime, exited_filetime) = process.times()?;
        let mut report = IncidentReport::new(ProcessIncident {
            process_id: process.id,
            exit_code,
            started_filetime,
            exited_filetime,
        })?;
        if exit_code == platform::incident::CAPTURED {
            let prompt = format!(
                "{}\n\nValidate the capture and create a local report ZIP?\n\nThe ZIP contains only the raw sample, validated metadata and report.txt. Original capture files are kept in place.\n\n{DISCLOSURE}",
                report.summary,
            );
            if !confirm(&prompt)? {
                return Ok(());
            }
            report.prepare(&self.capture_directory);
        }
        let mut details = report.details();
        if let Some(archive) = &report.archive {
            details.push_str(&format!(
                "\n\nLocal ZIP: {}\nZIP bytes: {}\nZIP SHA-256: {}",
                archive.path.display(),
                archive.bytes,
                archive.sha256
            ));
        }
        let action = if report.archive.is_some() {
            "Open the report folder and a GitHub issue draft? Attach the ZIP manually after reviewing it."
        } else {
            "Open a GitHub issue draft with these incident details?"
        };
        if confirm(&format!(
            "{details}\n\n{DISCLOSURE}\n\n{action}\n\nPress Ctrl+C to copy this dialog's details."
        ))? {
            let _archive = report
                .archive
                .as_ref()
                .map(|archive| archive.open_verified())
                .transpose()?;
            if let Some(archive) = &report.archive {
                shell_open(archive.path.parent().unwrap().as_os_str())?;
            }
            shell_open(OsStr::new(&report.issue_uri()))?;
        }
        Ok(())
    }
}

pub fn should_report(exit_code: u32) -> bool {
    platform::incident::needs_report(exit_code)
}

fn confirm(text: &str) -> Result<bool> {
    dialog(text, MB_YESNO | MB_DEFBUTTON2 | MB_ICONINFORMATION).map(|button| button == IDYES)
}

fn dialog(text: &str, style: MESSAGEBOX_STYLE) -> Result<i32> {
    let text = wide(OsStr::new(text))?;
    let title = wide(OsStr::new(TITLE))?;
    let button = unsafe {
        MessageBoxW(
            null_mut(),
            text.as_ptr(),
            title.as_ptr(),
            style | MB_SETFOREGROUND,
        )
    };
    if button == 0 {
        return Err(windows_error("MessageBoxW(capture report)"));
    }
    Ok(button)
}

fn shell_open(destination: &OsStr) -> Result<()> {
    let destination = wide(destination)?;
    let operation: Vec<u16> = "open\0".encode_utf16().collect();
    let result = unsafe {
        ShellExecuteW(
            null_mut(),
            operation.as_ptr(),
            destination.as_ptr(),
            null(),
            null(),
            SW_SHOWNORMAL,
        )
    } as isize;
    if result <= 32 {
        return Err(format!(
            "The report destination could not be opened (ShellExecuteW {result})."
        ));
    }
    Ok(())
}
