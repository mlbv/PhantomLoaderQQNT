// SPDX-FileCopyrightText: 2026 movblock
// SPDX-License-Identifier: LGPL-3.0-or-later

use super::*;

struct Fixture {
    root: PathBuf,
    bundle: Bundle,
    locations: Locations,
    original: Vec<u8>,
    profile: Vec<u8>,
}
impl Fixture {
    fn new() -> Self {
        Self::create(false)
    }
    fn portable() -> Self {
        Self::create(true)
    }
    fn create(portable: bool) -> Self {
        let root = std::env::temp_dir().join(format!("pl-{}", os::unique_token().unwrap()));
        let profile = bundle::tests::fixture(&root.join("bundle"));
        let bundle =
            Bundle::load_with_profile(&root.join("bundle"), false, false, &profile).unwrap();
        let locations = if portable {
            Locations::portable(&root.join("qq"), &bundle.profile).unwrap()
        } else {
            Locations::new(
                &root.join("qq"),
                &root.join("qq/PhantomLoaderQQNT"),
                &root.join("profile"),
                &root.join("desktop"),
                &bundle.profile,
            )
            .unwrap()
        };
        if !portable {
            fs::create_dir_all(&locations.desktop).unwrap();
        }
        fs::create_dir_all(locations.profile.join("plugins/example")).unwrap();
        fs::write(
            locations.profile.join("plugins/example/manifest.json"),
            b"plugin-owned",
        )
        .unwrap();
        let original = format!(r#"{{"main":"./application.asar/app_launcher/index.js","version":"{}","buildVersion":"{}","platform":"win32","eleArch":"x64"}}"#, bundle.profile.qq_version, bundle.profile.build_version).into_bytes();
        let package = locations.package(&bundle.profile).unwrap();
        fs::create_dir_all(package.parent().unwrap()).unwrap();
        fs::write(package, &original).unwrap();
        fs::write(locations.qq_root.join("QQ.exe"), b"fixture QQ").unwrap();
        Self {
            root,
            bundle,
            locations,
            original,
            profile,
        }
    }
    fn install(&self) -> Result<()> {
        self.install_mode(false)
    }
    fn install_portable(&self) -> Result<()> {
        self.install_mode(true)
    }
    fn install_mode(&self, portable: bool) -> Result<()> {
        let (owns, shortcut) = preflight_assets(&self.bundle, &self.locations, portable)?;
        let bootstrap = if portable {
            portable_bootstrap_bytes(&self.bundle.profile)?
        } else {
            bootstrap_bytes(&self.locations.install, &self.locations.profile)?
        };
        install_transaction(
            &self.bundle,
            &self.locations,
            &self.original,
            &modified_package(&self.original)?,
            &bootstrap,
            owns,
            shortcut,
            portable,
            |_| Ok(()),
        )
    }
    fn installed(&self, removal: bool) -> Result<Installed> {
        let bundle =
            Bundle::load_with_profile(&self.locations.install, true, removal, &self.profile)?;
        Installed::from_bundle(bundle, Some(&self.locations.qq_root), removal)
    }
    fn package(&self) -> PathBuf {
        self.locations.package(&self.bundle.profile).unwrap()
    }
    fn bootstrap(&self) -> PathBuf {
        self.locations.bootstrap(&self.bundle.profile).unwrap()
    }
    fn plugin(&self) -> PathBuf {
        self.locations.profile.join("plugins/example/manifest.json")
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).unwrap();
    }
}

#[test]
fn native_install_receipt_idempotence_launch_validation_and_removal_roundtrip() {
    let fixture = Fixture::new();
    assert_eq!(
        preflight_assets(&fixture.bundle, &fixture.locations, false).unwrap(),
        (true, false)
    );
    assert!(!fixture.locations.install.exists());
    fixture.install().unwrap();
    let installed = fixture.installed(false).unwrap();
    matching_installation(&installed, &fixture.bundle, &fixture.locations, false).unwrap();
    assert_eq!(
        bundle::read(&fixture.package()).unwrap(),
        modified_package(&fixture.original).unwrap()
    );
    assert!(
        os::shortcut_matches(
            &fixture.locations.shortcut().unwrap(),
            &fixture.locations.install,
            &fixture.locations.qq_root
        )
        .unwrap()
    );
    repair_shortcut(&installed).unwrap();
    uninstall_transaction(&fixture.installed(true).unwrap()).unwrap();
    assert_eq!(bundle::read(&fixture.package()).unwrap(), fixture.original);
    assert!(!fixture.locations.install.exists());
    assert!(!fixture.bootstrap().exists());
    assert!(!fixture.locations.shortcut().unwrap().exists());
    assert_eq!(bundle::read(&fixture.plugin()).unwrap(), b"plugin-owned");
}

fn updated_bundle(root: &Path) -> (Bundle, Vec<u8>) {
    let bundle_root = root.join("updated-bundle");
    let mut profile_bytes = bundle::tests::fixture(&bundle_root);
    let mut profile: serde_json::Value = serde_json::from_slice(&profile_bytes).unwrap();
    let version = "1.2.4";
    profile["platformVersion"] = version.into();
    profile["loaderVersion"] = version.into();
    profile_bytes = serde_json::to_vec(&profile).unwrap();
    fs::write(bundle_root.join("profile.json"), &profile_bytes).unwrap();
    fs::write(
        bundle_root.join("loader/distribution/profile.json"),
        &profile_bytes,
    )
    .unwrap();
    let loader_path = bundle_root.join("loader/package.json");
    let mut loader: serde_json::Value = bundle::json(&loader_path).unwrap();
    loader["version"] = version.into();
    fs::write(&loader_path, serde_json::to_vec(&loader).unwrap()).unwrap();
    fs::write(
        bundle_root.join("payload/phantomloader.exe"),
        b"injector-v2",
    )
    .unwrap();
    let mut manifest: serde_json::Value = bundle::json(&bundle_root.join("bundle.json")).unwrap();
    manifest["bundleVersion"] = version.into();
    manifest["loaderVersion"] = version.into();
    for entry in manifest["files"].as_array_mut().unwrap() {
        let path = entry["path"].as_str().unwrap().to_owned();
        if matches!(
            path.as_str(),
            "profile.json"
                | "loader/distribution/profile.json"
                | "loader/package.json"
                | "payload/phantomloader.exe"
        ) {
            let fingerprint = bundle::fingerprint(&bundle_root.join(&path), &path).unwrap();
            entry["bytes"] = fingerprint.bytes.into();
            entry["sha256"] = fingerprint.sha256.into();
        }
    }
    fs::write(
        bundle_root.join("bundle.json"),
        serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();
    let bundle = Bundle::load_with_profile(&bundle_root, false, false, &profile_bytes).unwrap();
    (bundle, profile_bytes)
}

#[test]
fn portable_update_replaces_runtime_and_preserves_profile() {
    let fixture = Fixture::portable();
    fixture.install_portable().unwrap();
    let (bundle, profile) = updated_bundle(&fixture.root);
    let installed = Installed::from_bundle(
        Bundle::load_with_profile(&fixture.locations.install, true, true, &profile).unwrap(),
        Some(&fixture.locations.qq_root),
        true,
    )
    .unwrap();
    let locations = Locations::portable(&installed.locations.qq_root, &bundle.profile).unwrap();
    let plan = plan_update(&installed, &bundle, &locations, true).unwrap();
    assert!(!plan.replace_package);
    assert!(!plan.replace_bootstrap);
    let commit =
        update_transaction(&installed, &bundle, &locations, &plan, true, |_| Ok(())).unwrap();
    finish_update_cleanup(commit).unwrap();
    let updated = Installed::from_bundle(
        Bundle::load_with_profile(&locations.install, true, false, &profile).unwrap(),
        Some(&fixture.locations.qq_root),
        false,
    )
    .unwrap();
    assert_eq!(updated.bundle.profile.loader_version, "1.2.4");
    assert!(updated.receipt.portable);
    assert!(updated.restore_package);
    assert_eq!(
        bundle::read(&locations.install.join("payload/phantomloader.exe")).unwrap(),
        b"injector-v2"
    );
    assert_eq!(
        bundle::read(&locations.profile.join("plugins/example/manifest.json")).unwrap(),
        b"plugin-owned"
    );
}

#[test]
fn standard_update_replaces_runtime_and_refreshes_shortcut() {
    let fixture = Fixture::new();
    fixture.install().unwrap();
    let (bundle, profile) = updated_bundle(&fixture.root);
    let installed = Installed::from_bundle(
        Bundle::load_with_profile(&fixture.locations.install, true, true, &profile).unwrap(),
        Some(&fixture.locations.qq_root),
        true,
    )
    .unwrap();
    let locations = Locations::new(
        &installed.locations.qq_root,
        &installed.locations.install,
        &installed.locations.profile,
        &installed.locations.desktop,
        &bundle.profile,
    )
    .unwrap();
    let plan = plan_update(&installed, &bundle, &locations, false).unwrap();
    let commit =
        update_transaction(&installed, &bundle, &locations, &plan, false, |_| Ok(())).unwrap();
    finish_update_cleanup(commit).unwrap();
    let updated = Installed::from_bundle(
        Bundle::load_with_profile(&locations.install, true, false, &profile).unwrap(),
        Some(&fixture.locations.qq_root),
        false,
    )
    .unwrap();
    assert_eq!(updated.bundle.profile.loader_version, "1.2.4");
    assert!(updated.restore_package);
    assert!(
        os::shortcut_matches(
            &locations.shortcut().unwrap(),
            &locations.install,
            &locations.qq_root
        )
        .unwrap()
    );
    assert_eq!(
        bundle::read(&locations.profile.join("plugins/example/manifest.json")).unwrap(),
        b"plugin-owned"
    );
}

fn updated_version_bundle(root: &Path) -> (Bundle, Vec<u8>, Vec<u8>) {
    let bundle_root = root.join("versioned-bundle");
    let mut profile_bytes = bundle::tests::fixture(&bundle_root);
    let mut profile: serde_json::Value = serde_json::from_slice(&profile_bytes).unwrap();
    let old_prefix = format!("versions/{}/", profile["qqVersion"].as_str().unwrap());
    let qq_version = "9.9.99-99999";
    let build_version = "99999";
    let version = "1.3.0";
    profile["platformVersion"] = version.into();
    profile["loaderVersion"] = version.into();
    profile["qqVersion"] = qq_version.into();
    profile["buildVersion"] = build_version.into();
    for file in profile["files"].as_array_mut().unwrap() {
        let path = file["path"]
            .as_str()
            .unwrap()
            .replace(&old_prefix, &format!("versions/{qq_version}/"));
        file["path"] = path.into();
    }
    let new_original = format!(
        r#"{{"main":"./application.asar/app_launcher/index.js","version":"{qq_version}","buildVersion":"{build_version}","platform":"win32","eleArch":"x64"}}"#
    )
    .into_bytes();
    profile["originalPackage"]["path"] =
        format!("versions/{qq_version}/resources/app/package.json").into();
    profile["originalPackage"]["bytes"] = (new_original.len() as u64).into();
    profile["originalPackage"]["sha256"] = bundle::hash(&new_original).into();
    profile_bytes = serde_json::to_vec(&profile).unwrap();
    fs::write(bundle_root.join("profile.json"), &profile_bytes).unwrap();
    fs::write(
        bundle_root.join("loader/distribution/profile.json"),
        &profile_bytes,
    )
    .unwrap();
    let loader_path = bundle_root.join("loader/package.json");
    let mut loader: serde_json::Value = bundle::json(&loader_path).unwrap();
    loader["version"] = version.into();
    fs::write(&loader_path, serde_json::to_vec(&loader).unwrap()).unwrap();
    fs::write(
        bundle_root.join("payload/phantomloader.exe"),
        b"injector-versioned",
    )
    .unwrap();
    let mut manifest: serde_json::Value = bundle::json(&bundle_root.join("bundle.json")).unwrap();
    manifest["bundleVersion"] = version.into();
    manifest["loaderVersion"] = version.into();
    manifest["qqVersion"] = qq_version.into();
    for entry in manifest["files"].as_array_mut().unwrap() {
        let path = entry["path"].as_str().unwrap().to_owned();
        if matches!(
            path.as_str(),
            "profile.json"
                | "loader/distribution/profile.json"
                | "loader/package.json"
                | "payload/phantomloader.exe"
        ) {
            let fingerprint = bundle::fingerprint(&bundle_root.join(&path), &path).unwrap();
            entry["bytes"] = fingerprint.bytes.into();
            entry["sha256"] = fingerprint.sha256.into();
        }
    }
    fs::write(
        bundle_root.join("bundle.json"),
        serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();
    let bundle = Bundle::load_with_profile(&bundle_root, false, false, &profile_bytes).unwrap();
    (bundle, profile_bytes, new_original)
}

#[test]
fn update_to_a_new_qqnt_profile_restores_old_package_and_installs_new_bootstrap() {
    let fixture = Fixture::portable();
    fixture.install_portable().unwrap();
    let (bundle, profile, new_original) = updated_version_bundle(&fixture.root);
    let new_package = fixture.locations.qq_root.join(format!(
        "versions/{}/resources/app/package.json",
        bundle.profile.qq_version
    ));
    fs::create_dir_all(new_package.parent().unwrap()).unwrap();
    fs::write(&new_package, &new_original).unwrap();
    let installed = Installed::from_bundle(
        Bundle::load_with_profile(&fixture.locations.install, true, true, &profile).unwrap(),
        Some(&fixture.locations.qq_root),
        true,
    )
    .unwrap();
    let locations = Locations::portable(&fixture.locations.qq_root, &bundle.profile).unwrap();
    let plan = plan_update(&installed, &bundle, &locations, true).unwrap();
    assert!(plan.old_package_restore);
    assert!(plan.old_bootstrap_retire);
    assert!(plan.create_bootstrap);
    assert!(plan.replace_package);
    let commit =
        update_transaction(&installed, &bundle, &locations, &plan, true, |_| Ok(())).unwrap();
    finish_update_cleanup(commit).unwrap();
    assert_eq!(bundle::read(&fixture.package()).unwrap(), fixture.original);
    assert_eq!(
        bundle::read(&new_package).unwrap(),
        modified_package(&new_original).unwrap()
    );
    assert!(locations.bootstrap(&bundle.profile).unwrap().exists());
    assert!(!fixture.bootstrap().exists());
    assert!(!fixture.bootstrap().parent().unwrap().exists());
    let updated = Installed::from_bundle(
        Bundle::load_with_profile(&locations.install, true, false, &profile).unwrap(),
        Some(&fixture.locations.qq_root),
        false,
    )
    .unwrap();
    assert_eq!(updated.bundle.profile.loader_version, "1.3.0");
    assert!(updated.restore_package);
    assert_eq!(
        bundle::read(&locations.profile.join("plugins/example/manifest.json")).unwrap(),
        b"plugin-owned"
    );
}

#[test]
fn portable_install_is_self_contained_and_relocatable_without_shortcut() {
    let fixture = Fixture::portable();
    fixture.install_portable().unwrap();
    let installed = fixture.installed(false).unwrap();
    assert!(installed.receipt.portable);
    assert!(installed.receipt.shortcut.is_none());
    assert!(installed.receipt.qq_root.as_os_str().is_empty());
    assert!(installed.receipt.install_directory.as_os_str().is_empty());
    assert!(installed.receipt.profile_directory.as_os_str().is_empty());
    assert!(installed.receipt.desktop_directory.as_os_str().is_empty());
    matching_installation(&installed, &fixture.bundle, &fixture.locations, true).unwrap();
    assert_eq!(installed.locations.profile, fixture.locations.profile);
    let bootstrap = String::from_utf8(bundle::read(&fixture.bootstrap()).unwrap()).unwrap();
    assert!(bootstrap.contains("path.resolve(__dirname, \"../../../../..\")"));
    assert!(bootstrap.contains("\"PhantomLoaderQQNT-data\""));
    assert!(
        !bootstrap.contains(
            &fixture
                .locations
                .install
                .to_string_lossy()
                .replace('\\', "\\\\")
        )
    );
    let moved_root = fixture.root.join("moved").join("qq");
    fs::create_dir_all(moved_root.parent().unwrap()).unwrap();
    fs::rename(&fixture.locations.qq_root, &moved_root).unwrap();
    let moved = Locations::portable(&moved_root, &fixture.bundle.profile).unwrap();
    let loaded = Installed::from_bundle(
        Bundle::load_with_profile(&moved.install, true, false, &fixture.profile).unwrap(),
        Some(&moved_root),
        false,
    )
    .unwrap();
    assert!(loaded.receipt.portable);
    assert!(paths::same(&loaded.locations.qq_root, &moved_root));
    assert!(paths::same(&loaded.locations.profile, &moved.profile));
    assert!(loaded.restore_package);
    uninstall_transaction(
        &Installed::from_bundle(
            Bundle::load_with_profile(&moved.install, true, true, &fixture.profile).unwrap(),
            Some(&moved_root),
            true,
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        bundle::read(&moved.package(&fixture.bundle.profile).unwrap()).unwrap(),
        fixture.original
    );
    assert!(!moved.install.exists());
    assert!(!moved.bootstrap(&fixture.bundle.profile).unwrap().exists());
    assert_eq!(
        bundle::read(&moved.profile.join("plugins/example/manifest.json")).unwrap(),
        b"plugin-owned"
    );
}

#[test]
fn preflight_refuses_unowned_bootstrap_invalid_shortcut_and_path_overlaps() {
    let fixture = Fixture::new();
    fs::create_dir_all(fixture.bootstrap().parent().unwrap()).unwrap();
    fs::write(fixture.bootstrap(), b"another program").unwrap();
    assert!(preflight_assets(&fixture.bundle, &fixture.locations, false).is_err());
    assert!(!fixture.locations.install.exists());
    fs::remove_file(fixture.bootstrap()).unwrap();
    fs::write(fixture.locations.shortcut().unwrap(), b"unrelated file").unwrap();
    assert!(preflight_assets(&fixture.bundle, &fixture.locations, false).is_err());
    assert!(
        Locations::new(
            &fixture.locations.qq_root,
            &fixture.locations.install,
            &fixture.locations.qq_root.join("plugins"),
            &fixture.locations.desktop,
            &fixture.bundle.profile
        )
        .is_err()
    );
    assert!(
        Locations::new(
            &fixture.locations.qq_root,
            &fixture.locations.qq_root.join("versions/loader"),
            &fixture.locations.profile,
            &fixture.locations.desktop,
            &fixture.bundle.profile
        )
        .is_err()
    );
}

#[test]
fn install_precommit_failure_removes_staged_runtime_without_touching_original_or_profile() {
    let fixture = Fixture::new();
    let modified = modified_package(&fixture.original).unwrap();
    let bootstrap =
        bootstrap_bytes(&fixture.locations.install, &fixture.locations.profile).unwrap();
    let failure = install_transaction(
        &fixture.bundle,
        &fixture.locations,
        &fixture.original,
        &modified,
        &bootstrap,
        true,
        false,
        false,
        |_| Err("injected precommit failure".into()),
    )
    .unwrap_err();
    assert!(failure.contains("rolled back"));
    assert_eq!(bundle::read(&fixture.package()).unwrap(), fixture.original);
    assert!(!fixture.locations.install.exists());
    assert!(!fixture.bootstrap().exists());
    assert!(!fixture.locations.shortcut().unwrap().exists());
    assert_eq!(bundle::read(&fixture.plugin()).unwrap(), b"plugin-owned");
    assert_eq!(fs::read_dir(&fixture.locations.desktop).unwrap().count(), 0);
    assert_eq!(fs::read_dir(&fixture.locations.qq_root).unwrap().count(), 2);
}

#[test]
fn uninstall_package_replacement_failure_restores_bootstrap_shortcut_and_intact_runtime() {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;

    let fixture = Fixture::new();
    fixture.install().unwrap();
    let installed = fixture.installed(true).unwrap();
    let shortcut = fixture.locations.shortcut().unwrap();
    let shortcut_bytes = bundle::read(&shortcut).unwrap();
    let bootstrap_bytes = bundle::read(&fixture.bootstrap()).unwrap();
    let package_lock = fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(fixture.package())
        .unwrap();
    let failure = uninstall_transaction(&installed).unwrap_err();
    assert!(failure.contains("rolled back"), "{failure}");
    assert_eq!(
        bundle::read(&fixture.package()).unwrap(),
        installed.modified
    );
    assert_eq!(bundle::read(&shortcut).unwrap(), shortcut_bytes);
    assert_eq!(bundle::read(&fixture.bootstrap()).unwrap(), bootstrap_bytes);
    fixture.installed(true).unwrap();
    assert_eq!(bundle::read(&fixture.plugin()).unwrap(), b"plugin-owned");
    drop(package_lock);
}

#[test]
fn locked_runtime_rolls_back_uninstall_and_can_be_retried() {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;

    let fixture = Fixture::new();
    fixture.install().unwrap();
    let installed = fixture.installed(true).unwrap();
    let runtime_lock = fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(
            fixture
                .locations
                .install
                .join("payload/phantomloader_payload.dll"),
        )
        .unwrap();
    let failure = uninstall_transaction(&installed).unwrap_err();
    assert!(failure.contains("rolled back"), "{failure}");
    fixture.installed(false).unwrap();
    drop(runtime_lock);
    uninstall_transaction(&fixture.installed(true).unwrap()).unwrap();
    assert!(!fixture.locations.install.exists());
    assert_eq!(bundle::read(&fixture.package()).unwrap(), fixture.original);
}

#[test]
fn native_installation_with_a_different_profile_can_only_be_removed() {
    let fixture = Fixture::new();
    fixture.install().unwrap();
    let install = &fixture.locations.install;
    assert!(Bundle::load(install, true, false).is_err());
    let installed = Installed::load(install, Some(&fixture.locations.qq_root), true).unwrap();
    uninstall_transaction(&installed).unwrap();
    assert!(!install.exists());
    assert_eq!(bundle::read(&fixture.package()).unwrap(), fixture.original);
    assert_eq!(bundle::read(&fixture.plugin()).unwrap(), b"plugin-owned");
}

#[test]
fn uninstall_after_qq_update_preserves_changed_package_shortcut_profile_and_unowned_bootstrap_files()
 {
    let fixture = Fixture::new();
    fixture.install().unwrap();
    let mut package: serde_json::Value = serde_json::from_slice(&fixture.original).unwrap();
    package["version"] = "future-build".into();
    let changed = serde_json::to_vec(&package).unwrap();
    fs::write(fixture.package(), &changed).unwrap();
    fs::write(
        fixture.locations.qq_root.join("versions/config.json"),
        br#"{"curVersion":"future-build"}"#,
    )
    .unwrap();
    fs::write(
        fixture.locations.qq_root.join("QQ.exe"),
        b"updated executable",
    )
    .unwrap();
    let unrelated = fixture.bootstrap().parent().unwrap().join("unowned.js");
    fs::write(&unrelated, b"another program").unwrap();
    let shortcut = fixture.locations.shortcut().unwrap();
    let other_install = fixture.root.join("another-loader");
    os::create_shortcut(&shortcut, &other_install, &fixture.locations.qq_root).unwrap();
    let changed_shortcut = bundle::read(&shortcut).unwrap();
    let installed = fixture.installed(true).unwrap();
    assert!(!installed.restore_package);
    assert!(!installed.remove_shortcut);
    uninstall_transaction(&installed).unwrap();
    assert_eq!(bundle::read(&fixture.package()).unwrap(), changed);
    assert_eq!(bundle::read(&shortcut).unwrap(), changed_shortcut);
    assert_eq!(bundle::read(&unrelated).unwrap(), b"another program");
    assert_eq!(bundle::read(&fixture.plugin()).unwrap(), b"plugin-owned");
    assert!(!fixture.bootstrap().exists());
}

#[test]
fn removal_refuses_changed_package_still_using_bootstrap_and_changed_owned_assets() {
    let fixture = Fixture::new();
    fixture.install().unwrap();
    let mut package: serde_json::Value =
        serde_json::from_slice(&modified_package(&fixture.original).unwrap()).unwrap();
    package["main"] = "./app_launcher/PhantomLoaderQQNT".into();
    fs::write(fixture.package(), serde_json::to_vec(&package).unwrap()).unwrap();
    assert!(
        fixture
            .installed(true)
            .err()
            .unwrap()
            .contains("still references")
    );
    fs::write(
        fixture.package(),
        modified_package(&fixture.original).unwrap(),
    )
    .unwrap();
    fs::write(fixture.bootstrap(), b"changed bootstrap").unwrap();
    assert!(
        fixture
            .installed(true)
            .err()
            .unwrap()
            .contains("bootstrap has changed")
    );
    assert!(fixture.locations.install.exists());
    assert_eq!(bundle::read(&fixture.plugin()).unwrap(), b"plugin-owned");
}

#[test]
fn removal_after_old_version_directory_disappears_preserves_profile() {
    let fixture = Fixture::new();
    fixture.install().unwrap();
    fs::remove_dir_all(fixture.locations.qq_root.join("versions")).unwrap();
    uninstall_transaction(&fixture.installed(true).unwrap()).unwrap();
    assert!(!fixture.locations.install.exists());
    assert_eq!(bundle::read(&fixture.plugin()).unwrap(), b"plugin-owned");
}

#[test]
fn powershell_schema_one_installation_is_validated_and_removed_as_inert_data() {
    let fixture = Fixture::new();
    fixture.install().unwrap();
    let install = &fixture.locations.install;
    let mut manifest: serde_json::Value = bundle::json(&install.join("bundle.json")).unwrap();
    let entries = manifest["files"].as_array_mut().unwrap();
    entries.retain(|entry| {
        entry["path"] != "PhantomLoader.exe" && entry["path"] != "PhantomLoaderUI.exe"
    });
    fs::remove_file(install.join("PhantomLoader.exe")).unwrap();
    fs::remove_file(install.join("PhantomLoaderUI.exe")).unwrap();
    for name in [
        "Installer.Common.psm1",
        "Incident.Common.psm1",
        "Report-Capture.ps1",
        "Install.ps1",
        "Uninstall.ps1",
        "Launch.ps1",
        "Install.cmd",
        "Uninstall.cmd",
        "Launch.cmd",
    ] {
        fs::write(install.join(name), b"inert fixture: never execute").unwrap();
        entries.push(
            serde_json::to_value(bundle::fingerprint(&install.join(name), name).unwrap()).unwrap(),
        );
    }
    fs::write(
        install.join("bundle.json"),
        serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();
    let legacy_bootstrap =
        b"'use strict';\r\nprocess.env.PHANTOMLOADERQQNT_PROFILE = 'legacy';\r\nrequire('loader');";
    fs::write(fixture.bootstrap(), legacy_bootstrap).unwrap();
    let mut receipt: Receipt = bundle::json(&install.join("state.json")).unwrap();
    receipt.bootstrap_sha256 = bundle::hash(legacy_bootstrap);
    receipt.owned_files = serde_json::from_value(manifest["files"].clone()).unwrap();
    receipt
        .owned_files
        .push(bundle::fingerprint(&install.join("bundle.json"), "bundle.json").unwrap());
    receipt.owned_files.push(
        bundle::fingerprint(
            &install.join("original-package.bin"),
            "original-package.bin",
        )
        .unwrap(),
    );
    fs::write(
        install.join("state.json"),
        serde_json::to_vec(&receipt).unwrap(),
    )
    .unwrap();
    assert!(Bundle::load_with_profile(install, true, false, &fixture.profile).is_err());
    let installed = fixture.installed(true).unwrap();
    assert!(installed.bundle.legacy);
    uninstall_transaction(&installed).unwrap();
    assert_eq!(bundle::read(&fixture.package()).unwrap(), fixture.original);
    assert_eq!(bundle::read(&fixture.plugin()).unwrap(), b"plugin-owned");
}

#[test]
fn package_and_bootstrap_bytes_match_legacy_encoding_contract() {
    let original = b"{\r\n  \"main\" : \"./application.asar/app_launcher/index.js\",\r\n  \"other\": true\r\n}\r\n";
    let expected =
        b"{\r\n  \"main\" : \"./app_launcher/PhantomLoaderQQNT.js\",\r\n  \"other\": true\r\n}\r\n";
    assert_eq!(modified_package(original).unwrap(), expected);
    assert_eq!(
        javascript_string("a\n\"\\\u{2028}"),
        "\"a\\u000a\\\"\\\\\\u2028\""
    );
    let bootstrap = bootstrap_bytes(
        Path::new("C:\\QQ\\PhantomLoaderQQNT"),
        Path::new("D:\\profile"),
    )
    .unwrap();
    assert!(bootstrap.ends_with(b"}\r\n"));
    let bootstrap = String::from_utf8(bootstrap).unwrap();
    assert!(bootstrap.contains("globalThis.__phantomloader_profile = "));
    assert!(!bootstrap.contains("process.env.PHANTOMLOADERQQNT_PROFILE = "));
    assert!(bootstrap.contains("delete globalThis.__phantomloader_profile;"));
    assert!(bootstrap.contains("delete process.env.PHANTOMLOADERQQNT_PROFILE;"));
}
