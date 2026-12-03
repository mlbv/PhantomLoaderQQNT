// SPDX-FileCopyrightText: 2026 movblock
// SPDX-License-Identifier: LGPL-3.0-or-later

#[path = "bundle.rs"]
mod bundle;
#[cfg(test)]
#[path = "lifecycle_tests.rs"]
mod lifecycle_tests;
#[path = "paths.rs"]
mod paths;
#[path = "transaction.rs"]
mod transaction;

use crate::{
    Result,
    cli::{Command, Options},
    os,
};
use bundle::{Bundle, Entry, Profile};
use launcher::target::{self, TargetProfile, ValidatedTarget};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    os::windows::ffi::OsStrExt,
    path::{Path, PathBuf},
};
use transaction::{Transaction, write_new};

const BOOTSTRAP_MAIN: &str = "./app_launcher/PhantomLoaderQQNT.js";
const SHORTCUT: &str = "QQNT (PhantomLoader).lnk";

#[derive(Clone)]
struct Locations {
    qq_root: PathBuf,
    install: PathBuf,
    profile: PathBuf,
    desktop: PathBuf,
}

impl Locations {
    fn new(
        qq_root: &Path,
        install: &Path,
        profile: &Path,
        desktop: &Path,
        contract: &Profile,
    ) -> Result<Self> {
        let locations = Self {
            qq_root: paths::absolute(qq_root)?,
            install: paths::absolute(install)?,
            profile: paths::absolute(profile)?,
            desktop: paths::absolute(desktop)?,
        };
        let captures = paths::join(&locations.profile, "data/dlvm_capture/captures")?;
        if captures.as_os_str().encode_wide().count()
            > contract.native.capture.max_directory_code_units
        {
            return Err(format!(
                "The capture directory must contain at most {} UTF-16 code units; choose a shorter --profile-directory",
                contract.native.capture.max_directory_code_units
            ));
        }
        let l = &locations;
        if paths::within(&l.qq_root, &l.install)
            || paths::within(&l.install, &l.qq_root.join("versions"))
            || paths::within(&l.profile, &l.qq_root)
            || paths::within(&l.qq_root, &l.profile)
            || paths::within(&l.profile, &l.install)
            || paths::within(&l.install, &l.profile)
            || paths::within(&l.desktop, &l.install)
        {
            return Err(
                "QQ, installation, profile and desktop directories overlap in an unsafe way".into(),
            );
        }
        Ok(locations)
    }
    fn shortcut(&self) -> Result<PathBuf> {
        paths::join(&self.desktop, SHORTCUT)
    }
    fn package(&self, profile: &Profile) -> Result<PathBuf> {
        paths::join(&self.qq_root, &profile.original_package.path)
    }
    fn bootstrap(&self, profile: &Profile) -> Result<PathBuf> {
        paths::join(
            self.package(profile)?.parent().unwrap(),
            "app_launcher/PhantomLoaderQQNT.js",
        )
    }
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct Receipt {
    schema_version: u32,
    product: String,
    qq_root: PathBuf,
    install_directory: PathBuf,
    profile_directory: PathBuf,
    desktop_directory: PathBuf,
    original_package_sha256: String,
    modified_package_sha256: String,
    bootstrap_sha256: String,
    owns_bootstrap_directory: bool,
    owned_files: Vec<Entry>,
    shortcut: Entry,
}

struct Installed {
    bundle: Bundle,
    receipt: Receipt,
    locations: Locations,
    original: Vec<u8>,
    modified: Vec<u8>,
    restore_package: bool,
    remove_bootstrap: bool,
    remove_shortcut: bool,
}

impl Installed {
    fn load(directory: &Path, expected_qq: Option<&Path>, removal: bool) -> Result<Self> {
        let bundle = Bundle::load(directory, true, removal)?;
        Self::from_bundle(bundle, expected_qq, removal)
    }
    fn from_bundle(bundle: Bundle, expected_qq: Option<&Path>, removal: bool) -> Result<Self> {
        let receipt: Receipt = bundle::json(&paths::join(&bundle.root, "state.json")?)?;
        if receipt.schema_version != 1
            || receipt.product != "PhantomLoaderQQNT"
            || !paths::same(&paths::absolute(&receipt.install_directory)?, &bundle.root)
            || expected_qq.is_some_and(|root| !paths::same(root, &receipt.qq_root))
        {
            return Err("Installation receipt does not match this installation".into());
        }
        let locations = Locations::new(
            &receipt.qq_root,
            &receipt.install_directory,
            &receipt.profile_directory,
            &receipt.desktop_directory,
            &bundle.profile,
        )?;
        let original = bundle::read(&paths::join(&bundle.root, "original-package.bin")?)?;
        let backup_entry = Entry {
            path: "original-package.bin".into(),
            bytes: original.len() as u64,
            sha256: bundle::hash(&original),
        };
        if backup_entry.bytes != bundle.profile.original_package.bytes
            || backup_entry.sha256 != bundle.profile.original_package.sha256
            || receipt.original_package_sha256 != backup_entry.sha256
        {
            return Err("Original package backup does not match the pinned original".into());
        }
        let modified = modified_package(&original)?;
        if receipt.modified_package_sha256 != bundle::hash(&modified) {
            return Err("The installed package fingerprint receipt is invalid".into());
        }
        let bootstrap = locations.bootstrap(&bundle.profile)?;
        let bootstrap_exists = paths::exists(&bootstrap)?;
        if bundle.legacy {
            if !bundle::valid_hash(&receipt.bootstrap_sha256) {
                return Err("The bootstrap fingerprint receipt is invalid".into());
            }
            if bootstrap_exists
                && receipt.bootstrap_sha256 != bundle::hash(&bundle::read(&bootstrap)?)
            {
                return Err("The owned bootstrap has changed".into());
            }
        } else {
            let expected_bootstrap = bootstrap_bytes(&locations.install, &locations.profile)?;
            if receipt.bootstrap_sha256 != bundle::hash(&expected_bootstrap) {
                return Err("The bootstrap fingerprint receipt is invalid".into());
            }
            if (!removal || bootstrap_exists) && bundle::read(&bootstrap)? != expected_bootstrap {
                return Err("The owned bootstrap has changed".into());
            }
        }
        let mut owned = bundle.manifest.files.clone();
        owned.extend([bundle.manifest_entry.clone(), backup_entry]);
        paths::exact(
            receipt.owned_files.iter().map(|e| e.path.as_str()),
            owned.iter().map(|e| e.path.as_str()),
            "Receipt",
        )?;
        for entry in &owned {
            if !receipt.owned_files.iter().any(|recorded| recorded == entry) {
                return Err(format!("Owned asset receipt differs: {}", entry.path));
            }
        }
        let package = locations.package(&bundle.profile)?;
        let current_package = if paths::exists(&package)? {
            Some(bundle::read(&package)?)
        } else {
            None
        };
        let restore_package = current_package.as_deref() == Some(modified.as_slice());
        if !restore_package {
            if !removal {
                return Err(
                    "QQNT package changed after installation; refusing to launch it".into(),
                );
            }
            if let Some(bytes) = &current_package {
                ensure_package_releases_bootstrap(bytes, &package, &bootstrap)?;
            }
        }
        let remove_bootstrap = bootstrap_exists;
        let shortcut = locations.shortcut()?;
        if !paths::same(Path::new(&receipt.shortcut.path), &shortcut)
            || !bundle::valid_hash(&receipt.shortcut.sha256)
        {
            return Err("Shortcut ownership receipt is invalid".into());
        }
        let remove_shortcut = if !paths::exists(&shortcut)? {
            false
        } else if bundle.legacy {
            bundle::fingerprint(&shortcut, &receipt.shortcut.path)? == receipt.shortcut
        } else {
            os::shortcut_matches(&shortcut, &locations.install, &locations.qq_root)?
        };
        Ok(Self {
            bundle,
            receipt,
            locations,
            original,
            modified,
            restore_package,
            remove_bootstrap,
            remove_shortcut,
        })
    }
}

pub fn run(options: &Options) -> Result<u32> {
    match &options.command {
        Command::VerifyBundle => {
            let directory = source_directory(options)?;
            Bundle::load(&directory, false, false)?;
            println!("Bundle verification passed: {}", directory.display());
            Ok(0)
        }
        Command::Install => install(options),
        Command::Uninstall => uninstall(options),
        Command::Launch => launch(options),
    }
}

fn source_directory(options: &Options) -> Result<PathBuf> {
    if let Some(path) = &options.bundle_directory {
        return paths::absolute(path);
    }
    executable_directory()
}
fn executable_directory() -> Result<PathBuf> {
    let executable =
        std::env::current_exe().map_err(|e| format!("Cannot locate PhantomLoader.exe: {e}"))?;
    paths::absolute(
        executable
            .parent()
            .ok_or("PhantomLoader.exe has no containing directory")?,
    )
}
fn qq_root(options: &Options) -> Result<PathBuf> {
    paths::absolute(&match &options.qq_root {
        Some(path) => path.clone(),
        None => os::discover_qq()?,
    })
}
fn installation(options: &Options) -> Result<(PathBuf, Option<PathBuf>)> {
    if let Some(install) = &options.install_directory {
        return Ok((
            paths::absolute(install)?,
            options
                .qq_root
                .as_ref()
                .map(|p| paths::absolute(p))
                .transpose()?,
        ));
    }
    let source = source_directory(options)?;
    if paths::exists(&paths::join(&source, "state.json")?)? {
        return Ok((
            source,
            options
                .qq_root
                .as_ref()
                .map(|p| paths::absolute(p))
                .transpose()?,
        ));
    }
    let root = qq_root(options)?;
    Ok((paths::join(&root, "PhantomLoaderQQNT")?, Some(root)))
}

fn install(options: &Options) -> Result<u32> {
    let source = source_directory(options)?;
    let bundle = Bundle::load(&source, paths::exists(&source.join("state.json"))?, false)?;
    let root = qq_root(options)?;
    let directory = match &options.install_directory {
        Some(path) => paths::absolute(path)?,
        None => paths::join(&root, "PhantomLoaderQQNT")?,
    };
    let profile = match &options.profile_directory {
        Some(path) => path.clone(),
        None => os::default_profile_directory()?,
    };
    let desktop = match &options.desktop_directory {
        Some(path) => path.clone(),
        None => os::known_folder(os::Folder::Desktop)?,
    };
    let locations = Locations::new(&root, &directory, &profile, &desktop, &bundle.profile)?;
    for destination in [&locations.install, &locations.profile] {
        if paths::within(&bundle.root, destination) || paths::within(destination, &bundle.root) {
            return Err("Bundle, installation and profile directories must be separate".into());
        }
    }
    os::assert_qq_stopped()?;
    if paths::exists(&locations.install)? {
        let installed = Installed::load(&locations.install, Some(&locations.qq_root), true)?;
        if installed.bundle.legacy {
            return Err("A PowerShell installation is present. Run PhantomLoader.exe uninstall with these QQ and installation paths, then install this native bundle using the same --profile-directory".into());
        }
        matching_installation(&installed, &bundle, &locations)?;
        let _validated = validate_target(&locations, &bundle.profile, false)?;
        if options.check_only {
            preview_pending_update(&locations.qq_root)?;
        } else {
            clear_pending_update(&locations.qq_root)?;
            repair_shortcut(&installed)?;
        }
        println!("The matching platform installation is already present and verified");
        return Ok(0);
    }
    let _validated = validate_target(&locations, &bundle.profile, true)?;
    let (owns_bootstrap_directory, shortcut_existed) = preflight_assets(&bundle, &locations)?;
    let shortcut = locations.shortcut()?;
    if options.check_only {
        preview_pending_update(&locations.qq_root)?;
        println!("Installation preflight passed; no files changed");
        return Ok(0);
    }
    let original = bundle::read(&locations.package(&bundle.profile)?)?;
    let modified = modified_package(&original)?;
    let bootstrap_bytes = bootstrap_bytes(&locations.install, &locations.profile)?;
    install_transaction(
        &bundle,
        &locations,
        &original,
        &modified,
        &bootstrap_bytes,
        owns_bootstrap_directory,
        shortcut_existed,
        |transaction| {
            os::assert_qq_stopped()?;
            clear_pending_update_transaction(&locations.qq_root, transaction)
        },
    )?;
    println!(
        "Installed successfully. Launch with '{}'. Profile: {}",
        shortcut.display(),
        locations.profile.display()
    );
    Ok(0)
}

fn matching_installation(
    installed: &Installed,
    bundle: &Bundle,
    locations: &Locations,
) -> Result<()> {
    if !paths::same(&installed.locations.profile, &locations.profile)
        || !paths::same(&installed.locations.desktop, &locations.desktop)
        || installed.bundle.manifest_entry.sha256 != bundle.manifest_entry.sha256
        || !installed.restore_package
        || !installed.remove_bootstrap
    {
        return Err(
            "An existing installation has different paths, bundle contents or package bytes".into(),
        );
    }
    Ok(())
}

fn preflight_assets(bundle: &Bundle, locations: &Locations) -> Result<(bool, bool)> {
    let bootstrap = locations.bootstrap(&bundle.profile)?;
    if paths::exists(&bootstrap)? {
        return Err(format!(
            "An unrelated file occupies the bootstrap destination: {}",
            bootstrap.display()
        ));
    }
    let shortcut = locations.shortcut()?;
    let shortcut_existed = paths::exists(&shortcut)?;
    if shortcut_existed {
        os::validate_shortcut(&shortcut)?;
    }
    let bootstrap_directory = bootstrap.parent().unwrap();
    let owns_bootstrap_directory = !paths::exists(bootstrap_directory)?;
    if !owns_bootstrap_directory {
        paths::require_directory(bootstrap_directory)?;
    }
    paths::require_directory(&locations.desktop)?;
    paths::require_directory(locations.install.parent().unwrap())?;
    Ok((owns_bootstrap_directory, shortcut_existed))
}

fn install_transaction(
    bundle: &Bundle,
    locations: &Locations,
    original: &[u8],
    modified: &[u8],
    bootstrap_bytes: &[u8],
    owns_bootstrap_directory: bool,
    shortcut_existed: bool,
    before_commit: impl FnOnce(&mut Transaction) -> Result<()>,
) -> Result<()> {
    let token = os::unique_token()?;
    let stage = paths::join(
        locations.install.parent().unwrap(),
        &format!(".PhantomLoaderQQNT-stage-{token}"),
    )?;
    let package = locations.package(&bundle.profile)?;
    let package_temp = paths::join(
        package.parent().unwrap(),
        &format!(".PhantomLoaderQQNT-package-{token}.tmp"),
    )?;
    let package_backup = package_temp.with_extension("bak");
    let shortcut = locations.shortcut()?;
    let shortcut_temp = paths::join(
        &locations.desktop,
        &format!(".PhantomLoaderQQNT-{token}.lnk"),
    )?;
    let shortcut_backup = shortcut_temp.with_extension("bak");
    let bootstrap = locations.bootstrap(&bundle.profile)?;
    let mut transaction = Transaction::default();
    for temporary in [&stage, &package_temp, &shortcut_temp] {
        transaction.temporary(temporary);
    }
    let outcome = (|| {
        bundle.stage(&stage)?;
        write_new(&stage.join("original-package.bin"), original)?;
        write_new(&package_temp, modified)?;
        os::create_shortcut(&shortcut_temp, &locations.install, &locations.qq_root)?;
        let shortcut_entry = bundle::fingerprint(
            &shortcut_temp,
            shortcut
                .to_str()
                .ok_or("Shortcut path must contain valid Unicode")?,
        )?;
        let mut owned = bundle.manifest.files.clone();
        owned.extend([
            bundle.manifest_entry.clone(),
            Entry {
                path: "original-package.bin".into(),
                bytes: original.len() as u64,
                sha256: bundle::hash(original),
            },
        ]);
        let receipt = Receipt {
            schema_version: 1,
            product: "PhantomLoaderQQNT".into(),
            qq_root: locations.qq_root.clone(),
            install_directory: locations.install.clone(),
            profile_directory: locations.profile.clone(),
            desktop_directory: locations.desktop.clone(),
            original_package_sha256: bundle::hash(original),
            modified_package_sha256: bundle::hash(modified),
            bootstrap_sha256: bundle::hash(bootstrap_bytes),
            owns_bootstrap_directory,
            owned_files: owned,
            shortcut: shortcut_entry,
        };
        write_new(
            &stage.join("state.json"),
            &serde_json::to_vec_pretty(&receipt).map_err(|e| e.to_string())?,
        )?;
        before_commit(&mut transaction)?;
        transaction.move_path(&stage, &locations.install)?;
        if owns_bootstrap_directory {
            transaction.create_directory(bootstrap.parent().unwrap())?;
        }
        transaction.create_file(&bootstrap, bootstrap_bytes)?;
        if shortcut_existed {
            let before = bundle::read(&shortcut)?;
            let after = bundle::read(&shortcut_temp)?;
            transaction.replace(&shortcut_temp, &shortcut, &shortcut_backup, &before, &after)?;
        } else {
            transaction.move_path(&shortcut_temp, &shortcut)?;
        }
        transaction.replace(&package_temp, &package, &package_backup, original, modified)?;
        Ok(())
    })();
    transaction.finish(outcome)
}

fn validate_target(
    locations: &Locations,
    profile: &Profile,
    original: bool,
) -> Result<ValidatedTarget> {
    let dll = paths::join(
        &locations.qq_root,
        &format!("versions/{}/QQNT.dll", profile.qq_version),
    )?;
    if dll.as_os_str().encode_wide().count() >= 260 {
        return Err("The QQNT.dll path must contain fewer than 260 UTF-16 code units".into());
    }
    for file in &profile.files {
        paths::join(&locations.qq_root, &file.path)?;
    }
    let validated = ValidatedTarget::validate_for_setup(
        &locations.qq_root.join("QQ.exe"),
        &TargetProfile::supported(),
    )?;
    let package = locations.package(profile)?;
    let bytes = bundle::read(&package)?;
    validate_package_metadata(&bytes, profile)?;
    if original
        && (bytes.len() as u64 != profile.original_package.bytes
            || bundle::hash(&bytes) != profile.original_package.sha256)
    {
        return Err(
            "QQNT package entry is already modified or differs from the pinned original".into(),
        );
    }
    if original {
        let value: serde_json::Value = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
        if value["main"].as_str() != Some(&profile.original_package.main) {
            return Err("QQNT package entry point is already modified".into());
        }
    }
    Ok(validated)
}

fn validate_package_metadata(bytes: &[u8], profile: &Profile) -> Result<()> {
    let value: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|e| format!("Invalid QQNT package JSON: {e}"))?;
    let build = match &value["buildVersion"] {
        serde_json::Value::String(s) => s.clone(),
        value => value.to_string(),
    };
    if value["version"].as_str() != Some(&profile.qq_version)
        || build != profile.build_version
        || value["platform"].as_str() != Some(&profile.platform)
        || value["eleArch"].as_str() != Some(&profile.architecture)
    {
        return Err("QQNT package metadata does not match the pinned profile".into());
    }
    Ok(())
}

fn selector_bytes(root: &Path) -> Result<Vec<u8>> {
    bundle::read(&paths::join(root, "versions/config.json")?)
}
fn preview_pending_update(root: &Path) -> Result<()> {
    if let Some(pending) = target::validate_version_selector_for_setup(
        &selector_bytes(root)?,
        &TargetProfile::supported(),
    )? {
        println!(
            "QQNT has a staged update to {pending}; this bundle would clear readyVersion before launching"
        );
    }
    Ok(())
}
fn clear_pending_update(root: &Path) -> Result<()> {
    let mut transaction = Transaction::default();
    let outcome = clear_pending_update_transaction(root, &mut transaction);
    transaction.finish(outcome)
}
fn clear_pending_update_transaction(root: &Path, transaction: &mut Transaction) -> Result<()> {
    let path = paths::join(root, "versions/config.json")?;
    let before = bundle::read(&path)?;
    if let Some(after) =
        target::clear_unsupported_pending_update(&before, &TargetProfile::supported())?
    {
        let temporary = paths::join(
            path.parent().unwrap(),
            &format!(".config-{}.tmp", os::unique_token()?),
        )?;
        let backup = temporary.with_extension("bak");
        transaction.temporary(&temporary);
        write_new(&temporary, &after)?;
        transaction.replace(&temporary, &path, &backup, &before, &after)?;
        println!("Cleared the unsupported staged QQNT update");
    }
    Ok(())
}

fn launch(options: &Options) -> Result<u32> {
    let directory = match &options.install_directory {
        Some(path) => paths::absolute(path)?,
        None => executable_directory()?,
    };
    let expected = options
        .qq_root
        .as_ref()
        .map(|p| paths::absolute(p))
        .transpose()?;
    let installed = Installed::load(&directory, expected.as_deref(), false)?;
    os::assert_qq_stopped()?;
    let validated = validate_target(&installed.locations, &installed.bundle.profile, false)?;
    if options.check_only {
        preview_pending_update(&installed.locations.qq_root)?;
        println!("Launch verification passed; no process started");
        return Ok(0);
    }
    clear_pending_update(&installed.locations.qq_root)?;
    repair_shortcut(&installed)?;
    let captures = paths::join(&installed.locations.profile, "data/dlvm_capture/captures")?;
    fs::create_dir_all(&captures).map_err(|e| {
        format!(
            "Cannot create capture directory {}: {e}",
            captures.display()
        )
    })?;
    drop(validated);
    os::launch(
        &paths::join(&installed.bundle.root, "payload/phantomloader.exe")?,
        &installed.locations.qq_root,
        &paths::join(&installed.bundle.root, "payload/phantomloader_payload.dll")?,
        &installed.locations.profile,
        &captures,
    )
}

fn repair_shortcut(installed: &Installed) -> Result<()> {
    let shortcut = installed.locations.shortcut()?;
    if paths::exists(&shortcut)? {
        if os::shortcut_matches(
            &shortcut,
            &installed.locations.install,
            &installed.locations.qq_root,
        )? {
            return Ok(());
        }
        os::validate_shortcut(&shortcut)?;
    }
    let temporary = paths::join(
        &installed.locations.desktop,
        &format!(".PhantomLoaderQQNT-{}.lnk", os::unique_token()?),
    )?;
    let backup = temporary.with_extension("bak");
    let mut transaction = Transaction::default();
    transaction.temporary(&temporary);
    let outcome = (|| {
        os::create_shortcut(
            &temporary,
            &installed.locations.install,
            &installed.locations.qq_root,
        )?;
        if paths::exists(&shortcut)? {
            let before = bundle::read(&shortcut)?;
            let after = bundle::read(&temporary)?;
            if before == after {
                return Ok(());
            }
            transaction.replace(&temporary, &shortcut, &backup, &before, &after)?;
        } else {
            transaction.move_path(&temporary, &shortcut)?;
        }
        Ok(())
    })();
    transaction.finish(outcome)
}

fn uninstall(options: &Options) -> Result<u32> {
    let (directory, expected) = installation(options)?;
    let installed = Installed::load(&directory, expected.as_deref(), true)?;
    os::assert_qq_stopped()?;
    if options.check_only {
        println!("Uninstallation preflight passed; the profile and plugins will be retained");
        return Ok(0);
    }
    uninstall_transaction(&installed)?;
    println!(
        "Owned platform assets removed. Profile retained: {}",
        installed.locations.profile.display()
    );
    Ok(0)
}

fn uninstall_transaction(installed: &Installed) -> Result<()> {
    let token = os::unique_token()?;
    let l = &installed.locations;
    let package = l.package(&installed.bundle.profile)?;
    let bootstrap = l.bootstrap(&installed.bundle.profile)?;
    let shortcut = l.shortcut()?;
    let retired_install = paths::join(
        installed.bundle.root.parent().unwrap(),
        &format!(".PhantomLoaderQQNT-remove-{token}"),
    )?;
    let retired_bootstrap = paths::join(
        bootstrap.parent().unwrap(),
        &format!(".PhantomLoaderQQNT-remove-{token}.js"),
    )?;
    let retired_shortcut = paths::join(
        &l.desktop,
        &format!(".PhantomLoaderQQNT-remove-{token}.lnk"),
    )?;
    let temporary = paths::join(
        package.parent().unwrap(),
        &format!(".PhantomLoaderQQNT-restore-{token}.tmp"),
    )?;
    let backup = temporary.with_extension("bak");
    let mut transaction = Transaction::default();
    transaction.temporary(&temporary);
    let outcome = (|| {
        if installed.restore_package {
            write_new(&temporary, &installed.original)?;
        }
        if installed.remove_bootstrap {
            transaction.retire(&bootstrap, &retired_bootstrap)?;
        }
        if installed.remove_shortcut {
            transaction.retire(&shortcut, &retired_shortcut)?;
        }
        transaction.move_path(&installed.bundle.root, &retired_install)?;
        if installed.restore_package {
            transaction.replace(
                &temporary,
                &package,
                &backup,
                &installed.modified,
                &installed.original,
            )?;
        }
        Ok(())
    })();
    transaction.finish(outcome)?;
    os::remove_retired_install(&retired_install).map_err(|error| {
        format!(
            "Installation retired to {}, but cleanup failed: {error}",
            retired_install.display()
        )
    })?;
    if installed.receipt.owns_bootstrap_directory && paths::exists(bootstrap.parent().unwrap())? {
        let mut entries = fs::read_dir(bootstrap.parent().unwrap()).map_err(|e| e.to_string())?;
        if entries.next().is_none() {
            fs::remove_dir(bootstrap.parent().unwrap()).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

fn modified_package(original: &[u8]) -> Result<Vec<u8>> {
    let text = std::str::from_utf8(original)
        .map_err(|e| format!("QQNT package is not valid UTF-8: {e}"))?;
    let expression =
        regex::Regex::new(r#"("main"\s*:\s*)"(?:\\.|[^"\\])*""#).map_err(|e| e.to_string())?;
    if !expression.is_match(text) {
        return Err("QQNT package has no string main entry".into());
    }
    Ok(expression
        .replacen(text, 1, |captures: &regex::Captures<'_>| {
            format!("{}\"{}\"", &captures[1], BOOTSTRAP_MAIN)
        })
        .into_owned()
        .into_bytes())
}
fn javascript_string(value: &str) -> String {
    let mut result = String::from("\"");
    for c in value.chars() {
        match c {
            '"' => result.push_str("\\\""),
            '\\' => result.push_str("\\\\"),
            c if c < ' ' || matches!(c, '\u{2028}' | '\u{2029}') => {
                result.push_str(&format!("\\u{:04x}", c as u32))
            }
            c => result.push(c),
        }
    }
    result.push('"');
    result
}
fn bootstrap_bytes(install: &Path, profile: &Path) -> Result<Vec<u8>> {
    let loader = install.join("loader");
    let loader = javascript_string(
        loader
            .to_str()
            .ok_or("Installation path must contain valid Unicode")?,
    );
    let profile = javascript_string(
        profile
            .to_str()
            .ok_or("Profile path must contain valid Unicode")?,
    );
    Ok(format!(
        "'use strict';\r\nglobalThis.__phantomloader_profile = {profile};\r\ntry {{\r\n  require({loader});\r\n}} finally {{\r\n  delete globalThis.__phantomloader_profile;\r\n  delete process.env.PHANTOMLOADERQQNT_PROFILE;\r\n  delete process.env.LITELOADERQQNT_PROFILE;\r\n  delete process.env.PHANTOMLOADER_NATIVE_COORDINATOR;\r\n}}\r\n"
    )
    .into_bytes())
}
fn ensure_package_releases_bootstrap(bytes: &[u8], package: &Path, bootstrap: &Path) -> Result<()> {
    let value: serde_json::Value = serde_json::from_slice(bytes)
        .map_err(|e| format!("Cannot inspect changed QQNT package: {e}"))?;
    if let Some(main) = value["main"].as_str().filter(|s| !s.is_empty()) {
        let main = package.parent().unwrap().join(main);
        let main = paths::absolute(&main)?;
        let mut with_extension = main.as_os_str().to_owned();
        with_extension.push(".js");
        if paths::same(&main, bootstrap) || paths::same(Path::new(&with_extension), bootstrap) {
            return Err("The changed QQNT package still references the owned bootstrap; removal would break its entry point".into());
        }
    }
    Ok(())
}
