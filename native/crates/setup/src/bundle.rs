// SPDX-FileCopyrightText: 2026 movblock
// SPDX-License-Identifier: LGPL-3.0-or-later

use super::paths;
use crate::Result;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::Read,
    path::{Path, PathBuf},
};

const PROFILE: &[u8] = include_bytes!("../../../../distribution/profile.json");
const NATIVE_PUBLIC: &[&str] = &[
    "README.md",
    "profile.json",
    "PhantomLoader.exe",
    "PhantomLoaderUI.exe",
];
const LEGACY_PUBLIC: &[&str] = &[
    "Installer.Common.psm1",
    "Incident.Common.psm1",
    "Report-Capture.ps1",
    "Install.ps1",
    "Uninstall.ps1",
    "Launch.ps1",
    "README.md",
    "Install.cmd",
    "Uninstall.cmd",
    "Launch.cmd",
    "profile.json",
];

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub path: String,
    pub bytes: u64,
    pub sha256: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Manifest {
    pub schema_version: u32,
    pub bundle_version: String,
    pub qq_version: String,
    pub loader_version: String,
    pub liteloader_compatibility_version: String,
    pub native_api_version: u32,
    pub files: Vec<Entry>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Profile {
    pub schema_version: u32,
    pub platform_version: String,
    pub qq_version: String,
    pub build_version: String,
    pub platform: String,
    pub architecture: String,
    pub loader_version: String,
    pub liteloader_compatibility_version: String,
    pub native_api_version: u32,
    pub original_package: OriginalPackage,
    pub files: Vec<TargetFile>,
    pub native: Native,
}
#[derive(Clone, Debug, Deserialize)]
pub struct OriginalPackage {
    pub path: String,
    pub bytes: u64,
    pub sha256: String,
    pub main: String,
}
#[derive(Clone, Debug, Deserialize)]
pub struct TargetFile {
    pub path: String,
    pub sha256: String,
    #[serde(default)]
    pub alternatives: Vec<Fingerprint>,
}
#[derive(Clone, Debug, Deserialize)]
pub struct Fingerprint {
    pub sha256: String,
}
#[derive(Clone, Debug, Deserialize)]
pub struct Native {
    pub capture: Capture,
}
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Capture {
    pub max_directory_code_units: usize,
}

pub struct Bundle {
    pub root: PathBuf,
    pub manifest: Manifest,
    pub manifest_entry: Entry,
    pub profile: Profile,
    pub legacy: bool,
}

pub fn read(path: &Path) -> Result<Vec<u8>> {
    fs::read(path).map_err(|e| format!("Cannot read {}: {e}", path.display()))
}
pub fn json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T> {
    serde_json::from_slice(&read(path)?)
        .map_err(|e| format!("Invalid JSON in {}: {e}", path.display()))
}
pub fn hash(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

pub fn fingerprint(path: &Path, relative: &str) -> Result<Entry> {
    paths::no_reparse(path)?;
    let mut file = File::open(path).map_err(|e| format!("Cannot open {}: {e}", path.display()))?;
    let metadata = file.metadata().map_err(|e| e.to_string())?;
    if !metadata.is_file() {
        return Err(format!("Expected a file: {}", path.display()));
    }
    let mut digest = Sha256::new();
    let mut buffer = vec![0; 1024 * 1024];
    loop {
        let count = file
            .read(&mut buffer)
            .map_err(|e| format!("Cannot read {}: {e}", path.display()))?;
        if count == 0 {
            break;
        }
        digest.update(&buffer[..count]);
    }
    Ok(Entry {
        path: relative.into(),
        bytes: metadata.len(),
        sha256: format!("{:x}", digest.finalize()),
    })
}
pub fn valid_hash(hash: &str) -> bool {
    hash.len() == 64 && hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}
pub fn verify(root: &Path, entry: &Entry) -> Result<()> {
    if !valid_hash(&entry.sha256) {
        return Err(format!("Invalid fingerprint: {}", entry.path));
    }
    let actual = fingerprint(&paths::join(root, &entry.path)?, &entry.path)?;
    if actual.bytes != entry.bytes || actual.sha256 != entry.sha256 {
        return Err(format!("File fingerprint mismatch: {}", entry.path));
    }
    Ok(())
}

fn semver(value: &str) -> bool {
    let parts: Vec<_> = value.split('.').collect();
    parts.len() == 3
        && parts.iter().all(|p| {
            !p.is_empty()
                && p.bytes().all(|b| b.is_ascii_digit())
                && (p.len() == 1 || !p.starts_with('0'))
        })
}

impl Bundle {
    pub fn load(directory: &Path, installed: bool, removal: bool) -> Result<Self> {
        Self::load_with_profile(directory, installed, removal, PROFILE)
    }
    pub(super) fn load_with_profile(
        directory: &Path,
        installed: bool,
        removal: bool,
        compiled_profile: &[u8],
    ) -> Result<Self> {
        let root = paths::absolute(directory)?;
        let manifest: Manifest = json(&paths::join(&root, "bundle.json")?)?;
        let legacy = !manifest
            .files
            .iter()
            .any(|entry| entry.path == "PhantomLoader.exe");
        let removing_installation = installed && removal;
        if legacy && !removing_installation {
            return Err("A native bundle must contain PhantomLoader.exe; PowerShell bundles are supported only for removal of an existing installation".into());
        }
        let profile_bytes = read(&paths::join(&root, "profile.json")?)?;
        if !removing_installation && profile_bytes != compiled_profile {
            return Err(
                "The bundle profile differs from the profile compiled into PhantomLoader.exe"
                    .into(),
            );
        }
        let profile: Profile = serde_json::from_slice(&profile_bytes)
            .map_err(|e| format!("Invalid bundle profile: {e}"))?;
        let valid_target_version =
            profile
                .qq_version
                .rsplit_once('-')
                .is_some_and(|(version, build)| {
                    semver(version)
                        && !build.is_empty()
                        && build.bytes().all(|digit| digit.is_ascii_digit())
                        && build == profile.build_version
                });
        if manifest.schema_version != 1
            || !semver(&manifest.bundle_version)
            || profile.schema_version != 1
            || !valid_target_version
            || profile.platform != "win32"
            || profile.architecture != "x64"
            || profile.loader_version != profile.platform_version
            || !semver(&profile.liteloader_compatibility_version)
            || profile.native_api_version != 1
            || manifest.bundle_version != profile.platform_version
            || manifest.qq_version != profile.qq_version
            || manifest.loader_version != profile.loader_version
            || manifest.liteloader_compatibility_version != profile.liteloader_compatibility_version
            || manifest.native_api_version != profile.native_api_version
        {
            return Err("Unsupported bundle schema, version or platform profile".into());
        }
        let prefix = format!("versions/{}/", profile.qq_version);
        let critical = [
            "QQ.exe".to_owned(),
            format!("{prefix}QQNT.dll"),
            format!("{prefix}resources/app/wrapper.node"),
            format!("{prefix}resources/app/application.asar"),
            format!("{prefix}resources/app/major.node"),
        ];
        paths::exact(
            profile.files.iter().map(|f| f.path.as_str()),
            critical.iter().map(String::as_str),
            "Profile",
        )?;
        if profile.original_package.path != format!("{prefix}resources/app/package.json")
            || profile.original_package.main != "./application.asar/app_launcher/index.js"
            || !valid_hash(&profile.original_package.sha256)
        {
            return Err("Unsupported original QQNT package contract".into());
        }
        for file in &profile.files {
            paths::join(&root, &file.path)?;
            if !valid_hash(&file.sha256) || file.alternatives.iter().any(|f| !valid_hash(&f.sha256))
            {
                return Err("Invalid profile fingerprint".into());
            }
        }
        let public = if legacy { LEGACY_PUBLIC } else { NATIVE_PUBLIC };
        let mut expected = Vec::new();
        for entry in &manifest.files {
            if entry.path.contains('\\') || !allowed(&entry.path, public, legacy) {
                return Err(format!("Unsupported bundle asset: {}", entry.path));
            }
            verify(&root, entry)?;
            expected.push(entry.path.as_str());
        }
        for path in public.iter().copied().chain([
            "payload/phantomloader.exe",
            "payload/phantomloader_payload.dll",
            "loader/package.json",
            "loader/LICENSE",
            "loader/src/main.js",
            "loader/src/main/capture.js",
            "loader/distribution/profile.json",
        ]) {
            if !expected.contains(&path) {
                return Err(format!("Bundle manifest omits required asset: {path}"));
            }
        }
        if read(&paths::join(&root, "loader/distribution/profile.json")?)? != profile_bytes {
            return Err("Loader runtime profile differs from the canonical bundle profile".into());
        }
        expected.push("bundle.json");
        if installed {
            expected.extend(["state.json", "original-package.bin"]);
        }
        let actual = paths::files(&root)?;
        paths::exact(actual.iter().map(String::as_str), expected, "Bundle")?;
        let loader: serde_json::Value = json(&paths::join(&root, "loader/package.json")?)?;
        if loader["version"].as_str() != Some(&profile.loader_version)
            || loader["compatibility"]["liteloader"].as_str()
                != Some(&profile.liteloader_compatibility_version)
            || loader["main"].as_str() != Some("./src/main.js")
        {
            return Err("Bundled loader version or entry point mismatch".into());
        }
        let manifest_entry = fingerprint(&root.join("bundle.json"), "bundle.json")?;
        Ok(Self {
            root,
            manifest,
            manifest_entry,
            profile,
            legacy,
        })
    }
    pub fn stage(&self, destination: &Path) -> Result<()> {
        fs::create_dir(destination).map_err(|e| {
            format!(
                "Cannot create staging directory {}: {e}",
                destination.display()
            )
        })?;
        for entry in self
            .manifest
            .files
            .iter()
            .chain(std::iter::once(&self.manifest_entry))
        {
            let target = paths::join(destination, &entry.path)?;
            fs::create_dir_all(target.parent().unwrap()).map_err(|e| e.to_string())?;
            fs::copy(paths::join(&self.root, &entry.path)?, &target)
                .map_err(|e| format!("Cannot stage {}: {e}", entry.path))?;
            verify(destination, entry)?;
        }
        Ok(())
    }
}

fn allowed(path: &str, public: &[&str], legacy: bool) -> bool {
    if public.contains(&path) {
        return true;
    }
    if !legacy
        && path.rsplit('.').next().is_some_and(|ext| {
            ["ps1", "psm1", "cmd", "bat"]
                .iter()
                .any(|v| ext.eq_ignore_ascii_case(v))
        })
    {
        return false;
    }
    matches!(
        path,
        "payload/phantomloader.exe"
            | "payload/phantomloader_payload.dll"
            | "loader/package.json"
            | "loader/LICENSE"
            | "loader/distribution/profile.json"
    ) || path
        .strip_prefix("loader/src/")
        .is_some_and(|rest| !rest.is_empty())
        || path
            .strip_prefix("licenses/")
            .is_some_and(|rest| !rest.contains('/') && rest.ends_with(".txt"))
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    pub fn fixture(root: &Path) -> Vec<u8> {
        let mut profile: serde_json::Value = serde_json::from_slice(PROFILE).unwrap();
        let original = format!(r#"{{"main":"./application.asar/app_launcher/index.js","version":"{}","buildVersion":"{}","platform":"win32","eleArch":"x64"}}"#, profile["qqVersion"].as_str().unwrap(), profile["buildVersion"].as_str().unwrap()).into_bytes();
        profile["originalPackage"]["bytes"] = (original.len() as u64).into();
        profile["originalPackage"]["sha256"] = hash(&original).into();
        let profile_bytes = serde_json::to_vec(&profile).unwrap();
        let mut assets: Vec<(&str, Vec<u8>)> = NATIVE_PUBLIC
            .iter()
            .map(|name| (*name, b"asset".to_vec()))
            .collect();
        assets
            .iter_mut()
            .find(|(name, _)| *name == "profile.json")
            .unwrap()
            .1 = profile_bytes.clone();
        assets.extend([("payload/phantomloader.exe", b"injector".to_vec()), ("payload/phantomloader_payload.dll", b"payload".to_vec()), ("loader/package.json", format!(r#"{{"version":"{}","compatibility":{{"liteloader":"5.2.1"}},"main":"./src/main.js"}}"#, profile["loaderVersion"].as_str().unwrap()).into_bytes()), ("loader/LICENSE", b"license".to_vec()), ("loader/src/main.js", b"main".to_vec()), ("loader/src/main/capture.js", b"capture".to_vec()), ("loader/distribution/profile.json", profile_bytes.clone())]);
        fs::create_dir_all(root).unwrap();
        let mut entries = Vec::new();
        for (name, bytes) in assets {
            let path = root.join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, &bytes).unwrap();
            entries.push(Entry {
                path: name.into(),
                bytes: bytes.len() as u64,
                sha256: hash(&bytes),
            });
        }
        let manifest = serde_json::json!({"schemaVersion":1,"bundleVersion":profile["platformVersion"],"qqVersion":profile["qqVersion"],"loaderVersion":profile["loaderVersion"],"liteloaderCompatibilityVersion":"5.2.1","nativeApiVersion":1,"files":entries});
        fs::write(
            root.join("bundle.json"),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
        profile_bytes
    }
    #[test]
    fn validates_exact_profile_inventory_and_fingerprints() {
        let root = std::env::temp_dir().join(format!(
            "phantom-bundle-{}",
            crate::os::unique_token().unwrap()
        ));
        let profile = fixture(&root);
        assert!(Bundle::load_with_profile(&root, false, false, &profile).is_ok());
        assert!(Bundle::load_with_profile(&root, false, false, PROFILE).is_err());
        fs::write(root.join("unexpected.txt"), b"extra").unwrap();
        assert!(Bundle::load_with_profile(&root, false, false, &profile).is_err());
        fs::remove_file(root.join("unexpected.txt")).unwrap();
        fs::write(root.join("payload/phantomloader.exe"), b"changed").unwrap();
        assert!(Bundle::load_with_profile(&root, false, false, &profile).is_err());
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn script_assets_are_only_accepted_in_legacy_inventory() {
        assert!(!allowed("Launch.ps1", NATIVE_PUBLIC, false));
        assert!(!allowed("loader/src/hidden.cmd", NATIVE_PUBLIC, false));
        assert!(allowed("Launch.ps1", LEGACY_PUBLIC, true));
    }
}
