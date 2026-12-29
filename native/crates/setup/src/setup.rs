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
const INSTALL_DIRECTORY: &str = "PhantomLoaderQQNT";
const PORTABLE_PROFILE_DIRECTORY: &str = "PhantomLoaderQQNT-data";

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
        locations.validate_capture_directory(contract)?;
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
    fn portable(qq_root: &Path, contract: &Profile) -> Result<Self> {
        let qq_root = paths::absolute(qq_root)?;
        let locations = Self {
            install: paths::join(&qq_root, INSTALL_DIRECTORY)?,
            profile: paths::join(&qq_root, PORTABLE_PROFILE_DIRECTORY)?,
            desktop: PathBuf::new(),
            qq_root,
        };
        locations.validate_capture_directory(contract)?;
        Ok(locations)
    }
    fn validate_capture_directory(&self, contract: &Profile) -> Result<()> {
        let captures = paths::join(&self.profile, "data/dlvm_capture/captures")?;
        if captures.as_os_str().encode_wide().count()
            > contract.native.capture.max_directory_code_units
        {
            return Err(format!(
                "The capture directory must contain at most {} UTF-16 code units; choose a shorter --profile-directory",
                contract.native.capture.max_directory_code_units
            ));
        }
        Ok(())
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
    #[serde(default)]
    portable: bool,
    qq_root: PathBuf,
    install_directory: PathBuf,
    profile_directory: PathBuf,
    desktop_directory: PathBuf,
    original_package_sha256: String,
    modified_package_sha256: String,
    bootstrap_sha256: String,
    owns_bootstrap_directory: bool,
    owned_files: Vec<Entry>,
    #[serde(default)]
    shortcut: Option<Entry>,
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
        let standard_receipt = receipt.schema_version == 1
            && !receipt.portable
            && receipt.shortcut.is_some()
            && !receipt.qq_root.as_os_str().is_empty()
            && !receipt.install_directory.as_os_str().is_empty()
            && !receipt.profile_directory.as_os_str().is_empty()
            && !receipt.desktop_directory.as_os_str().is_empty();
        let portable_receipt = receipt.schema_version == 2
            && receipt.portable
            && receipt.shortcut.is_none()
            && receipt.qq_root.as_os_str().is_empty()
            && receipt.install_directory.as_os_str().is_empty()
            && receipt.profile_directory.as_os_str().is_empty()
            && receipt.desktop_directory.as_os_str().is_empty();
        if receipt.product != "PhantomLoaderQQNT"
            || !(standard_receipt || portable_receipt)
            || (bundle.legacy && receipt.portable)
        {
            return Err("Installation receipt does not match this installation".into());
        }
        let expected_qq = expected_qq.map(paths::absolute).transpose()?;
        let locations = if receipt.portable {
            let qq_root = bundle
                .root
                .parent()
                .ok_or("Portable installation directory has no QQNT root")?;
            if expected_qq
                .as_deref()
                .is_some_and(|root| !paths::same(root, qq_root))
            {
                return Err("Installation receipt does not match this installation".into());
            }
            let locations = Locations::portable(qq_root, &bundle.profile)?;
            if !paths::same(&locations.install, &bundle.root) {
                return Err(
                    "Portable installation must remain in PhantomLoaderQQNT beneath the QQNT root"
                        .into(),
                );
            }
            locations
        } else {
            if !paths::same(&paths::absolute(&receipt.install_directory)?, &bundle.root)
                || expected_qq
                    .as_deref()
                    .is_some_and(|root| !paths::same(root, &receipt.qq_root))
            {
                return Err("Installation receipt does not match this installation".into());
            }
            Locations::new(
                &receipt.qq_root,
                &receipt.install_directory,
                &receipt.profile_directory,
                &receipt.desktop_directory,
                &bundle.profile,
            )?
        };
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
            let expected_bootstrap = if receipt.portable {
                portable_bootstrap_bytes(&bundle.profile)?
            } else {
                bootstrap_bytes(&locations.install, &locations.profile)?
            };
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
        let remove_shortcut = if receipt.portable {
            false
        } else {
            let receipt_shortcut = receipt
                .shortcut
                .as_ref()
                .ok_or("Installation receipt does not match this installation")?;
            let shortcut = locations.shortcut()?;
            if !paths::same(Path::new(&receipt_shortcut.path), &shortcut)
                || !bundle::valid_hash(&receipt_shortcut.sha256)
            {
                return Err("Shortcut ownership receipt is invalid".into());
            }
            if !paths::exists(&shortcut)? {
                false
            } else if bundle.legacy {
                bundle::fingerprint(&shortcut, &receipt_shortcut.path)? == *receipt_shortcut
            } else {
                os::shortcut_matches(&shortcut, &locations.install, &locations.qq_root)?
            }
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
        Command::Update => update(options),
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
fn resolve_qq_path(path: &Path) -> Result<PathBuf> {
    let absolute = paths::absolute(path)?;
    if absolute
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.eq_ignore_ascii_case("QQ.exe"))
    {
        let parent = absolute
            .parent()
            .ok_or("The QQNT executable has no containing directory")?;
        return Ok(parent.to_path_buf());
    }
    Ok(absolute)
}
fn qq_root(options: &Options) -> Result<PathBuf> {
    match &options.qq_root {
        Some(path) => resolve_qq_path(path),
        None => paths::absolute(&os::discover_qq()?),
    }
}
fn installation(options: &Options) -> Result<(PathBuf, Option<PathBuf>)> {
    let expected = options
        .qq_root
        .as_ref()
        .map(|path| resolve_qq_path(path))
        .transpose()?;
    if let Some(install) = &options.install_directory {
        return Ok((paths::absolute(install)?, expected));
    }
    let source = source_directory(options)?;
    if paths::exists(&paths::join(&source, "state.json")?)? {
        return Ok((source, expected));
    }
    let root = match expected {
        Some(root) => root,
        None => paths::absolute(&os::discover_qq()?)?,
    };
    Ok((paths::join(&root, INSTALL_DIRECTORY)?, Some(root)))
}

fn install(options: &Options) -> Result<u32> {
    let portable = options.portable;
    let source = source_directory(options)?;
    let bundle = Bundle::load(&source, paths::exists(&source.join("state.json"))?, false)?;
    let root = qq_root(options)?;
    let locations = if portable {
        Locations::portable(&root, &bundle.profile)?
    } else {
        let directory = match &options.install_directory {
            Some(path) => paths::absolute(path)?,
            None => paths::join(&root, INSTALL_DIRECTORY)?,
        };
        let profile = match &options.profile_directory {
            Some(path) => path.clone(),
            None => os::default_profile_directory()?,
        };
        let desktop = match &options.desktop_directory {
            Some(path) => path.clone(),
            None => os::known_folder(os::Folder::Desktop)?,
        };
        Locations::new(&root, &directory, &profile, &desktop, &bundle.profile)?
    };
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
        matching_installation(&installed, &bundle, &locations, portable)?;
        let _validated = validate_target(&locations, &bundle.profile, false)?;
        if options.check_only {
            preview_pending_update(&locations.qq_root)?;
        } else {
            clear_pending_update(&locations.qq_root)?;
            if !portable {
                repair_shortcut(&installed)?;
            }
        }
        println!("The matching platform installation is already present and verified");
        return Ok(0);
    }
    let _validated = validate_target(&locations, &bundle.profile, true)?;
    let (owns_bootstrap_directory, shortcut_existed) =
        preflight_assets(&bundle, &locations, portable)?;
    if options.check_only {
        preview_pending_update(&locations.qq_root)?;
        println!("Installation preflight passed; no files changed");
        return Ok(0);
    }
    let original = bundle::read(&locations.package(&bundle.profile)?)?;
    let modified = modified_package(&original)?;
    let bootstrap_bytes = if portable {
        portable_bootstrap_bytes(&bundle.profile)?
    } else {
        bootstrap_bytes(&locations.install, &locations.profile)?
    };
    install_transaction(
        &bundle,
        &locations,
        &original,
        &modified,
        &bootstrap_bytes,
        owns_bootstrap_directory,
        shortcut_existed,
        portable,
        |transaction| {
            os::assert_qq_stopped()?;
            clear_pending_update_transaction(&locations.qq_root, transaction)
        },
    )?;
    if portable {
        println!(
            "Portable installation completed. Launch with '{}' or 'PhantomLoader.exe launch'. Profile: {}",
            locations.install.join("PhantomLoader.exe").display(),
            locations.profile.display()
        );
    } else {
        let shortcut = locations.shortcut()?;
        println!(
            "Installed successfully. Launch with '{}'. Profile: {}",
            shortcut.display(),
            locations.profile.display()
        );
    }
    Ok(0)
}

fn update_directory(options: &Options, expected: Option<&Path>) -> Result<PathBuf> {
    let require_receipt = |directory: PathBuf| -> Result<PathBuf> {
        if paths::exists(&paths::join(&directory, "state.json")?)? {
            Ok(directory)
        } else {
            Err(format!(
                "No PhantomLoaderQQNT installation receipt was found at {}",
                directory.display()
            ))
        }
    };
    if let Some(path) = &options.install_directory {
        return require_receipt(paths::absolute(path)?);
    }
    let executable = executable_directory()?;
    if paths::exists(&paths::join(&executable, "state.json")?)? {
        return Ok(executable);
    }
    let root = match expected {
        Some(root) => root.to_path_buf(),
        None => paths::absolute(&os::discover_qq()?)?,
    };
    require_receipt(paths::join(&root, INSTALL_DIRECTORY)?)
}

struct UpdatePlan {
    old_package: PathBuf,
    new_package: PathBuf,
    original: Vec<u8>,
    modified: Vec<u8>,
    old_package_restore: bool,
    new_package_before: Vec<u8>,
    replace_package: bool,
    old_bootstrap: PathBuf,
    new_bootstrap: PathBuf,
    new_bootstrap_bytes: Vec<u8>,
    old_bootstrap_retire: bool,
    bootstrap_before: Vec<u8>,
    replace_bootstrap: bool,
    create_bootstrap: bool,
    owns_bootstrap_directory: bool,
    shortcut_existed: bool,
}

struct UpdateCommit {
    retired_install: PathBuf,
    obsolete_bootstrap_directory: Option<PathBuf>,
}

fn plan_update(
    installed: &Installed,
    bundle: &Bundle,
    locations: &Locations,
    portable: bool,
) -> Result<UpdatePlan> {
    let old_package = installed.locations.package(&installed.bundle.profile)?;
    let new_package = locations.package(&bundle.profile)?;
    let same_package = paths::same(&old_package, &new_package);
    let current_package = bundle::read(&new_package)?;
    let (original, modified, old_package_restore, new_package_before, replace_package) =
        if same_package && installed.restore_package {
            if installed.original.len() as u64 != bundle.profile.original_package.bytes
                || bundle::hash(&installed.original) != bundle.profile.original_package.sha256
            {
                return Err(
                    "The existing installation targets a different QQNT package; uninstall it before updating"
                        .into(),
                );
            }
            validate_original_package(&installed.original, &bundle.profile)?;
            let modified = modified_package(&installed.original)?;
            let replace = modified != current_package;
            (
                installed.original.clone(),
                modified,
                false,
                current_package,
                replace,
            )
        } else {
            validate_original_package(&current_package, &bundle.profile)?;
            let modified = modified_package(&current_package)?;
            let replace = modified != current_package;
            (
                current_package.clone(),
                modified,
                !same_package && installed.restore_package,
                current_package,
                replace,
            )
        };

    let old_bootstrap = installed.locations.bootstrap(&installed.bundle.profile)?;
    let new_bootstrap = locations.bootstrap(&bundle.profile)?;
    let same_bootstrap = paths::same(&old_bootstrap, &new_bootstrap);
    let old_bootstrap_exists = installed.remove_bootstrap;
    let new_bootstrap_bytes = if portable {
        portable_bootstrap_bytes(&bundle.profile)?
    } else {
        bootstrap_bytes(&locations.install, &locations.profile)?
    };
    let bootstrap_exists = paths::exists(&new_bootstrap)?;
    let bootstrap_before = if bootstrap_exists {
        bundle::read(&new_bootstrap)?
    } else {
        Vec::new()
    };
    let mut old_bootstrap_retire = false;
    let mut replace_bootstrap = false;
    let mut create_bootstrap = false;
    let owns_bootstrap_directory;
    if bootstrap_exists {
        if same_bootstrap && old_bootstrap_exists {
            replace_bootstrap = bootstrap_before != new_bootstrap_bytes;
            owns_bootstrap_directory = installed.receipt.owns_bootstrap_directory;
        } else {
            return Err(format!(
                "An unrelated file occupies the bootstrap destination: {}",
                new_bootstrap.display()
            ));
        }
    } else {
        create_bootstrap = true;
        let parent = new_bootstrap.parent().unwrap();
        if paths::exists(parent)? {
            paths::require_directory(parent)?;
            owns_bootstrap_directory = if same_bootstrap {
                installed.receipt.owns_bootstrap_directory
            } else {
                false
            };
        } else {
            owns_bootstrap_directory = true;
        }
    }
    if !same_bootstrap && old_bootstrap_exists {
        old_bootstrap_retire = true;
    }
    let shortcut_existed = if portable {
        false
    } else {
        let shortcut = locations.shortcut()?;
        let existed = paths::exists(&shortcut)?;
        if existed {
            os::validate_shortcut(&shortcut)?;
        }
        paths::require_directory(&locations.desktop)?;
        existed
    };
    Ok(UpdatePlan {
        old_package,
        new_package,
        original,
        modified,
        old_package_restore,
        new_package_before,
        replace_package,
        old_bootstrap,
        new_bootstrap,
        new_bootstrap_bytes,
        old_bootstrap_retire,
        bootstrap_before,
        replace_bootstrap,
        create_bootstrap,
        owns_bootstrap_directory,
        shortcut_existed,
    })
}

fn update_transaction(
    installed: &Installed,
    bundle: &Bundle,
    locations: &Locations,
    plan: &UpdatePlan,
    portable: bool,
    before_commit: impl FnOnce(&mut Transaction) -> Result<()>,
) -> Result<UpdateCommit> {
    let token = os::unique_token()?;
    let parent = locations.install.parent().unwrap();
    let stage = paths::join(parent, &format!(".PhantomLoaderQQNT-update-stage-{token}"))?;
    let retired_install = paths::join(parent, &format!(".PhantomLoaderQQNT-update-old-{token}"))?;
    let package_temp = paths::join(
        plan.new_package.parent().unwrap(),
        &format!(".PhantomLoaderQQNT-update-package-{token}.tmp"),
    )?;
    let package_backup = package_temp.with_extension("bak");
    let old_package_temp = paths::join(
        plan.old_package.parent().unwrap(),
        &format!(".PhantomLoaderQQNT-update-restore-{token}.tmp"),
    )?;
    let old_package_backup = old_package_temp.with_extension("bak");
    let bootstrap_temp = paths::join(
        plan.new_bootstrap.parent().unwrap(),
        &format!(".PhantomLoaderQQNT-update-bootstrap-{token}.tmp"),
    )?;
    let bootstrap_backup = bootstrap_temp.with_extension("bak");
    let retired_old_bootstrap = paths::join(
        plan.old_bootstrap.parent().unwrap(),
        &format!(".PhantomLoaderQQNT-update-bootstrap-{token}.js"),
    )?;
    let (shortcut, shortcut_temp, shortcut_backup) = if portable {
        (None, None, None)
    } else {
        let shortcut = locations.shortcut()?;
        let temporary = paths::join(
            &locations.desktop,
            &format!(".PhantomLoaderQQNT-update-{token}.lnk"),
        )?;
        let backup = temporary.with_extension("bak");
        (Some(shortcut), Some(temporary), Some(backup))
    };
    let mut transaction = Transaction::default();
    transaction.temporary(&stage);
    if plan.replace_package {
        transaction.temporary(&package_temp);
    }
    if plan.old_package_restore {
        transaction.temporary(&old_package_temp);
    }
    if plan.replace_bootstrap {
        transaction.temporary(&bootstrap_temp);
    }
    if let Some(temporary) = &shortcut_temp {
        transaction.temporary(temporary);
    }
    let outcome = (|| {
        let shortcut_entry = match (&shortcut_temp, &shortcut) {
            (Some(temporary), Some(destination)) => {
                os::create_shortcut(temporary, &locations.install, &locations.qq_root)?;
                Some(bundle::fingerprint(
                    temporary,
                    destination
                        .to_str()
                        .ok_or("Shortcut path must contain valid Unicode")?,
                )?)
            }
            (None, None) => None,
            _ => unreachable!(),
        };
        bundle.stage(&stage)?;
        write_new(&stage.join("original-package.bin"), &plan.original)?;
        if plan.replace_package {
            write_new(&package_temp, &plan.modified)?;
        }
        if plan.old_package_restore {
            write_new(&old_package_temp, &installed.original)?;
        }
        if plan.replace_bootstrap {
            write_new(&bootstrap_temp, &plan.new_bootstrap_bytes)?;
        }
        let mut owned = bundle.manifest.files.clone();
        owned.extend([
            bundle.manifest_entry.clone(),
            Entry {
                path: "original-package.bin".into(),
                bytes: plan.original.len() as u64,
                sha256: bundle::hash(&plan.original),
            },
        ]);
        let receipt = Receipt {
            schema_version: if portable { 2 } else { 1 },
            product: "PhantomLoaderQQNT".into(),
            portable,
            qq_root: if portable {
                PathBuf::new()
            } else {
                locations.qq_root.clone()
            },
            install_directory: if portable {
                PathBuf::new()
            } else {
                locations.install.clone()
            },
            profile_directory: if portable {
                PathBuf::new()
            } else {
                locations.profile.clone()
            },
            desktop_directory: if portable {
                PathBuf::new()
            } else {
                locations.desktop.clone()
            },
            original_package_sha256: bundle::hash(&plan.original),
            modified_package_sha256: bundle::hash(&plan.modified),
            bootstrap_sha256: bundle::hash(&plan.new_bootstrap_bytes),
            owns_bootstrap_directory: plan.owns_bootstrap_directory,
            owned_files: owned,
            shortcut: shortcut_entry.clone(),
        };
        write_new(
            &stage.join("state.json"),
            &serde_json::to_vec_pretty(&receipt).map_err(|e| e.to_string())?,
        )?;
        before_commit(&mut transaction)?;
        transaction.move_path(&installed.bundle.root, &retired_install)?;
        transaction.move_path(&stage, &locations.install)?;
        if plan.old_bootstrap_retire {
            transaction.retire(&plan.old_bootstrap, &retired_old_bootstrap)?;
        }
        if plan.replace_bootstrap {
            transaction.replace(
                &bootstrap_temp,
                &plan.new_bootstrap,
                &bootstrap_backup,
                &plan.bootstrap_before,
                &plan.new_bootstrap_bytes,
            )?;
        } else if plan.create_bootstrap {
            let bootstrap_parent = plan.new_bootstrap.parent().unwrap();
            if plan.owns_bootstrap_directory && !paths::exists(bootstrap_parent)? {
                transaction.create_directory(bootstrap_parent)?;
            }
            transaction.create_file(&plan.new_bootstrap, &plan.new_bootstrap_bytes)?;
        }
        if let (Some(temporary), Some(destination), Some(backup)) =
            (&shortcut_temp, &shortcut, &shortcut_backup)
        {
            if plan.shortcut_existed {
                let before = bundle::read(destination)?;
                let after = bundle::read(temporary)?;
                if before != after {
                    transaction.replace(temporary, destination, backup, &before, &after)?;
                }
            } else {
                transaction.move_path(temporary, destination)?;
            }
        }
        if plan.old_package_restore {
            transaction.replace(
                &old_package_temp,
                &plan.old_package,
                &old_package_backup,
                &installed.modified,
                &installed.original,
            )?;
        }
        if plan.replace_package {
            transaction.replace(
                &package_temp,
                &plan.new_package,
                &package_backup,
                &plan.new_package_before,
                &plan.modified,
            )?;
        }
        Ok(())
    })();
    transaction.finish(outcome)?;
    let obsolete_bootstrap_directory = if !paths::same(&plan.old_bootstrap, &plan.new_bootstrap)
        && installed.receipt.owns_bootstrap_directory
    {
        Some(plan.old_bootstrap.parent().unwrap().to_path_buf())
    } else {
        None
    };
    Ok(UpdateCommit {
        retired_install,
        obsolete_bootstrap_directory,
    })
}

fn finish_update_cleanup(commit: UpdateCommit) -> Result<()> {
    os::remove_retired_install(&commit.retired_install).map_err(|error| {
        format!("Update completed, but removing the previous runtime failed: {error}")
    })?;
    if let Some(directory) = commit.obsolete_bootstrap_directory {
        if paths::exists(&directory)? {
            let mut entries = fs::read_dir(&directory).map_err(|e| e.to_string())?;
            if entries.next().is_none() {
                fs::remove_dir(&directory).map_err(|e| e.to_string())?;
            }
        }
    }
    Ok(())
}

fn update(options: &Options) -> Result<u32> {
    let source = source_directory(options)?;
    if options.bundle_directory.is_none() && paths::exists(&paths::join(&source, "state.json")?)? {
        return Err(
            "Run update from the extracted replacement bundle or supply --bundle-directory <extracted>"
                .into(),
        );
    }
    let bundle = Bundle::load(&source, false, false)?;
    let expected_root = options
        .qq_root
        .as_ref()
        .map(|path| resolve_qq_path(path))
        .transpose()?;
    let directory = update_directory(options, expected_root.as_deref())?;
    let installed = Installed::load(&directory, expected_root.as_deref(), true)?;
    if installed.bundle.legacy {
        return Err("A PowerShell installation is present. Run PhantomLoader.exe uninstall with these QQ and installation paths, then install this native bundle using the same --profile-directory".into());
    }
    let portable = installed.receipt.portable;
    if options.portable && !portable {
        return Err("--portable does not match the existing standard installation".into());
    }
    let locations = if portable {
        Locations::portable(&installed.locations.qq_root, &bundle.profile)?
    } else {
        Locations::new(
            &installed.locations.qq_root,
            &installed.locations.install,
            &installed.locations.profile,
            &installed.locations.desktop,
            &bundle.profile,
        )?
    };
    if !paths::same(&locations.install, &installed.bundle.root) {
        return Err("The existing runtime is outside the expected installation directory".into());
    }
    for destination in [&locations.install, &locations.profile] {
        if paths::within(&bundle.root, destination) || paths::within(destination, &bundle.root) {
            return Err("Bundle, installation and profile directories must be separate".into());
        }
    }
    os::assert_qq_stopped()?;
    if installed.bundle.manifest_entry.sha256 == bundle.manifest_entry.sha256
        && paths::same(&installed.locations.install, &locations.install)
        && paths::same(&installed.locations.profile, &locations.profile)
        && (portable || paths::same(&installed.locations.desktop, &locations.desktop))
        && installed.restore_package
        && installed.remove_bootstrap
    {
        let _validated = validate_target(&locations, &bundle.profile, false)?;
        if options.check_only {
            preview_pending_update(&locations.qq_root)?;
            println!("Update verification passed; installation is already up to date");
        } else {
            clear_pending_update(&locations.qq_root)?;
            if !portable {
                repair_shortcut(&installed)?;
            }
            println!("Installation is already up to date");
        }
        return Ok(0);
    }
    let _validated = validate_target(&locations, &bundle.profile, false)?;
    let plan = plan_update(&installed, &bundle, &locations, portable)?;
    if options.check_only {
        preview_pending_update(&locations.qq_root)?;
        println!("Update preflight passed; no files changed");
        return Ok(0);
    }
    let commit = update_transaction(
        &installed,
        &bundle,
        &locations,
        &plan,
        portable,
        |transaction| {
            os::assert_qq_stopped()?;
            clear_pending_update_transaction(&locations.qq_root, transaction)
        },
    )?;
    finish_update_cleanup(commit)?;
    if portable {
        println!(
            "Portable update completed. Launch with '{}'. Profile retained: {}",
            locations.install.join("PhantomLoader.exe").display(),
            locations.profile.display()
        );
    } else {
        let shortcut = locations.shortcut()?;
        println!(
            "Updated successfully. Launch with '{}'. Profile retained: {}",
            shortcut.display(),
            locations.profile.display()
        );
    }
    Ok(0)
}

fn validate_original_package(bytes: &[u8], profile: &Profile) -> Result<()> {
    if bytes.len() as u64 != profile.original_package.bytes
        || bundle::hash(bytes) != profile.original_package.sha256
    {
        return Err(
            "QQNT package entry is already modified or differs from the pinned original".into(),
        );
    }
    let value: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|e| format!("Invalid QQNT package JSON: {e}"))?;
    if value["main"].as_str() != Some(&profile.original_package.main) {
        return Err("QQNT package entry point is already modified".into());
    }
    Ok(())
}

fn matching_installation(
    installed: &Installed,
    bundle: &Bundle,
    locations: &Locations,
    portable: bool,
) -> Result<()> {
    if installed.receipt.portable != portable
        || !paths::same(&installed.locations.profile, &locations.profile)
        || (!portable && !paths::same(&installed.locations.desktop, &locations.desktop))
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

fn preflight_assets(
    bundle: &Bundle,
    locations: &Locations,
    portable: bool,
) -> Result<(bool, bool)> {
    let bootstrap = locations.bootstrap(&bundle.profile)?;
    if paths::exists(&bootstrap)? {
        return Err(format!(
            "An unrelated file occupies the bootstrap destination: {}",
            bootstrap.display()
        ));
    }
    let shortcut_existed = if portable {
        false
    } else {
        let shortcut = locations.shortcut()?;
        let existed = paths::exists(&shortcut)?;
        if existed {
            os::validate_shortcut(&shortcut)?;
        }
        existed
    };
    let bootstrap_directory = bootstrap.parent().unwrap();
    let owns_bootstrap_directory = !paths::exists(bootstrap_directory)?;
    if !owns_bootstrap_directory {
        paths::require_directory(bootstrap_directory)?;
    }
    if !portable {
        paths::require_directory(&locations.desktop)?;
    }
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
    portable: bool,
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
    let shortcut = if portable {
        None
    } else {
        Some(locations.shortcut()?)
    };
    let shortcut_temp = if portable {
        None
    } else {
        Some(paths::join(
            &locations.desktop,
            &format!(".PhantomLoaderQQNT-{token}.lnk"),
        )?)
    };
    let shortcut_backup = shortcut_temp
        .as_ref()
        .map(|path| path.with_extension("bak"));
    let bootstrap = locations.bootstrap(&bundle.profile)?;
    let mut transaction = Transaction::default();
    transaction.temporary(&stage);
    transaction.temporary(&package_temp);
    if let Some(temporary) = &shortcut_temp {
        transaction.temporary(temporary);
    }
    let outcome = (|| {
        bundle.stage(&stage)?;
        write_new(&stage.join("original-package.bin"), original)?;
        write_new(&package_temp, modified)?;
        let shortcut_entry = match (&shortcut_temp, &shortcut) {
            (Some(temporary), Some(destination)) => {
                os::create_shortcut(temporary, &locations.install, &locations.qq_root)?;
                Some(bundle::fingerprint(
                    temporary,
                    destination
                        .to_str()
                        .ok_or("Shortcut path must contain valid Unicode")?,
                )?)
            }
            (None, None) => None,
            _ => unreachable!(),
        };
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
            schema_version: if portable { 2 } else { 1 },
            product: "PhantomLoaderQQNT".into(),
            portable,
            qq_root: if portable {
                PathBuf::new()
            } else {
                locations.qq_root.clone()
            },
            install_directory: if portable {
                PathBuf::new()
            } else {
                locations.install.clone()
            },
            profile_directory: if portable {
                PathBuf::new()
            } else {
                locations.profile.clone()
            },
            desktop_directory: if portable {
                PathBuf::new()
            } else {
                locations.desktop.clone()
            },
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
        if let (Some(temporary), Some(destination), Some(backup)) =
            (&shortcut_temp, &shortcut, &shortcut_backup)
        {
            if shortcut_existed {
                let before = bundle::read(destination)?;
                let after = bundle::read(temporary)?;
                transaction.replace(temporary, destination, backup, &before, &after)?;
            } else {
                transaction.move_path(temporary, destination)?;
            }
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
    if original {
        validate_original_package(&bytes, profile)?;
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
    let expected = options
        .qq_root
        .as_ref()
        .map(|p| resolve_qq_path(p))
        .transpose()?;
    let directory = match &options.install_directory {
        Some(path) => paths::absolute(path)?,
        None => {
            let executable = executable_directory()?;
            if paths::exists(&paths::join(&executable, "state.json")?)? {
                executable
            } else if let Some(root) = &expected {
                let candidate = paths::join(root, INSTALL_DIRECTORY)?;
                if paths::exists(&paths::join(&candidate, "state.json")?)? {
                    candidate
                } else {
                    return Err(format!(
                        "No PhantomLoaderQQNT installation was found at {} or {}",
                        executable.display(),
                        candidate.display()
                    ));
                }
            } else {
                executable
            }
        }
    };
    if !paths::exists(&paths::join(&directory, "state.json")?)? {
        return Err(format!(
            "No PhantomLoaderQQNT installation receipt was found at {}",
            directory.display()
        ));
    }
    let installed = Installed::load(&directory, expected.as_deref(), false)?;
    os::assert_qq_stopped()?;
    let validated = validate_target(&installed.locations, &installed.bundle.profile, false)?;
    if options.check_only {
        preview_pending_update(&installed.locations.qq_root)?;
        println!("Launch verification passed; no process started");
        return Ok(0);
    }
    clear_pending_update(&installed.locations.qq_root)?;
    if !installed.receipt.portable {
        repair_shortcut(&installed)?;
    }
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
        &options.qq_arguments,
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
    let shortcut = if installed.receipt.portable {
        None
    } else {
        Some(l.shortcut()?)
    };
    let retired_install = paths::join(
        installed.bundle.root.parent().unwrap(),
        &format!(".PhantomLoaderQQNT-remove-{token}"),
    )?;
    let retired_bootstrap = paths::join(
        bootstrap.parent().unwrap(),
        &format!(".PhantomLoaderQQNT-remove-{token}.js"),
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
            let shortcut = shortcut
                .as_ref()
                .ok_or("Portable installation has no desktop shortcut")?;
            let retired_shortcut = paths::join(
                &l.desktop,
                &format!(".PhantomLoaderQQNT-remove-{token}.lnk"),
            )?;
            transaction.retire(shortcut, &retired_shortcut)?;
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
fn portable_bootstrap_bytes(profile: &Profile) -> Result<Vec<u8>> {
    let parts: Vec<_> = profile
        .original_package
        .path
        .split(['/', '\\'])
        .filter(|part| !part.is_empty())
        .collect();
    let parent_depth = parts
        .len()
        .checked_sub(1)
        .filter(|depth| *depth > 0)
        .ok_or("QQNT package path has no directory")?;
    let parent = std::iter::repeat_n("..", parent_depth + 1)
        .collect::<Vec<_>>()
        .join("/");
    Ok(format!(
        "'use strict';\r\nvar path = require(\"path\");\r\nvar root = path.resolve(__dirname, \"{parent}\");\r\nglobalThis.__phantomloader_profile = path.join(root, \"{PORTABLE_PROFILE_DIRECTORY}\");\r\ntry {{\r\n  require(path.join(root, \"{INSTALL_DIRECTORY}\", \"loader\"));\r\n}} finally {{\r\n  delete globalThis.__phantomloader_profile;\r\n  delete process.env.PHANTOMLOADERQQNT_PROFILE;\r\n  delete process.env.LITELOADERQQNT_PROFILE;\r\n  delete process.env.PHANTOMLOADER_NATIVE_COORDINATOR;\r\n}}\r\n"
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
