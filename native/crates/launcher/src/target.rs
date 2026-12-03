// SPDX-FileCopyrightText: 2026 movblock
// SPDX-License-Identifier: LGPL-3.0-or-later

use std::{
    fmt,
    fs::{File, OpenOptions},
    io::Read,
    os::windows::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

use serde::{
    Deserializer,
    de::{self, Deserialize, DeserializeSeed, MapAccess, SeqAccess, Visitor},
};
use serde_json::value::RawValue;
use sha2::{Digest, Sha256};
use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;

use crate::{Result, process::full_path};

const MAX_SELECTOR_BYTES: u64 = 1024 * 1024;
const MAX_JSON_DEPTH: usize = 64;
const SELECTORS: [&str; 5] = [
    "curVersion",
    "baseVersion",
    "buildId",
    "readyVersion",
    "readyInstaller",
];

pub struct TargetProfile<'a> {
    pub qq_version: &'a str,
    pub selector_bases: &'a [platform::profile::SelectorBase],
    pub files: &'a [platform::profile::TargetFile],
}

impl TargetProfile<'static> {
    pub fn supported() -> Self {
        Self {
            qq_version: platform::profile::QQ_VERSION,
            selector_bases: platform::profile::SELECTOR_BASES,
            files: platform::profile::FILES,
        }
    }
}

struct Selectors([Option<String>; 5]);

impl<'de> Deserialize<'de> for Selectors {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct Root;
        impl<'de> Visitor<'de> for Root {
            type Value = Selectors;
            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                formatter.write_str("a version selector object")
            }
            fn visit_map<A: MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Selectors, A::Error> {
                let mut selectors = Selectors(std::array::from_fn(|_| None));
                let mut keys = std::collections::HashSet::new();
                while let Some(key) = map.next_key::<String>()? {
                    if !keys.insert(key.clone()) {
                        return Err(de::Error::custom("duplicate version selector field"));
                    }
                    if let Some(index) = SELECTORS.iter().position(|name| *name == key) {
                        if selectors.0[index].is_some() {
                            return Err(de::Error::custom("duplicate version selector"));
                        }
                        selectors.0[index] = Some(map.next_value::<String>()?);
                    } else {
                        if SELECTORS.iter().any(|name| key.eq_ignore_ascii_case(name)) {
                            return Err(de::Error::custom("incorrect version selector field case"));
                        }
                        let raw = map.next_value::<&RawValue>()?;
                        validate_unknown(raw, 1).map_err(de::Error::custom)?;
                    }
                }
                if selectors.0[..3].iter().any(Option::is_none) {
                    return Err(de::Error::custom("missing version selector"));
                }
                Ok(selectors)
            }
        }
        deserializer.deserialize_map(Root)
    }
}

// Raw numbers retain JSON's full range; strings still undergo Unicode decoding.
fn validate_unknown(raw: &RawValue, depth: usize) -> std::result::Result<(), serde_json::Error> {
    if depth > MAX_JSON_DEPTH {
        return Err(<serde_json::Error as de::Error>::custom(
            "JSON nesting exceeds 64",
        ));
    }
    let text = raw.get();
    let mut deserializer = serde_json::Deserializer::from_str(text);
    match text.as_bytes()[0] {
        b'{' => deserializer.deserialize_map(UnknownContainer(depth))?,
        b'[' => deserializer.deserialize_seq(UnknownContainer(depth))?,
        b'"' => {
            String::deserialize(&mut deserializer)?;
        }
        _ => {
            de::IgnoredAny::deserialize(&mut deserializer)?;
        }
    }
    deserializer.end()
}

struct UnknownContainer(usize);

impl<'de> Visitor<'de> for UnknownContainer {
    type Value = ();
    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("a JSON container")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> std::result::Result<(), A::Error> {
        while map.next_key::<String>()?.is_some() {
            map.next_value_seed(UnknownValue(self.0 + 1))?;
        }
        Ok(())
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut sequence: A) -> std::result::Result<(), A::Error> {
        while sequence
            .next_element_seed(UnknownValue(self.0 + 1))?
            .is_some()
        {}
        Ok(())
    }
}

struct UnknownValue(usize);

impl<'de> DeserializeSeed<'de> for UnknownValue {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> std::result::Result<(), D::Error> {
        let raw = <&RawValue>::deserialize(deserializer)?;
        validate_unknown(raw, self.0).map_err(de::Error::custom)
    }
}

pub fn validate_version_selector(json: &[u8], profile: &TargetProfile<'_>) -> Result<()> {
    validate_selectors(json, profile, false).map(|_| ())
}

pub fn validate_version_selector_for_setup(
    json: &[u8],
    profile: &TargetProfile<'_>,
) -> Result<Option<String>> {
    validate_selectors(json, profile, true)
}

fn validate_selectors(
    json: &[u8],
    profile: &TargetProfile<'_>,
    allow_pending: bool,
) -> Result<Option<String>> {
    const INVALID: &str = "versions/config.json must be valid UTF-8 JSON with unique top-level curVersion, baseVersion and buildId strings, an optional readyVersion string, and an empty readyInstaller string when present";
    if json.is_empty() || json.len() as u64 > MAX_SELECTOR_BYTES {
        return Err(INVALID.into());
    }
    let text = std::str::from_utf8(json).map_err(|_| INVALID.to_owned())?;
    let selectors: Selectors = serde_json::from_str(text).map_err(|_| INVALID.to_owned())?;
    for index in [0, 3, 4] {
        let actual = selectors.0[index].as_deref().unwrap_or("");
        let expected = if index == 4 { "" } else { profile.qq_version };
        if actual != expected && !(index == 3 && (actual.is_empty() || allow_pending)) {
            return Err(format!(
                "Unsupported versions/config.json selector: {}",
                SELECTORS[index]
            ));
        }
    }
    let base_version = selectors.0[1].as_deref().unwrap();
    let build_id = selectors.0[2].as_deref().unwrap();
    if !profile
        .selector_bases
        .iter()
        .any(|base| base.base_version == base_version && base.build_id == build_id)
    {
        return Err("Unsupported versions/config.json selector: baseVersion/buildId pair".into());
    }
    Ok(selectors.0[3]
        .clone()
        .filter(|pending| !pending.is_empty() && pending != profile.qq_version))
}

/// Clears only readyVersion's JSON value, retaining unknown fields and number encodings.
pub fn clear_unsupported_pending_update(
    json: &[u8],
    profile: &TargetProfile<'_>,
) -> Result<Option<Vec<u8>>> {
    if validate_version_selector_for_setup(json, profile)?.is_none() {
        return Ok(None);
    }
    struct ReadyValue;
    impl<'de> Visitor<'de> for ReadyValue {
        type Value = &'de RawValue;
        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("a selector object")
        }
        fn visit_map<A: MapAccess<'de>>(
            self,
            mut map: A,
        ) -> std::result::Result<Self::Value, A::Error> {
            let mut ready = None;
            while let Some(key) = map.next_key::<String>()? {
                let value = map.next_value::<&RawValue>()?;
                if key == "readyVersion" {
                    ready = Some(value);
                }
            }
            ready.ok_or_else(|| de::Error::custom("missing readyVersion"))
        }
    }
    let text = std::str::from_utf8(json).map_err(|e| e.to_string())?;
    let value = serde_json::Deserializer::from_str(text)
        .deserialize_map(ReadyValue)
        .map_err(|e| e.to_string())?;
    let offset = value.get().as_ptr() as usize - text.as_ptr() as usize;
    let mut cleared = text.to_owned();
    cleared.replace_range(offset..offset + value.get().len(), "\"\"");
    Ok(Some(cleared.into_bytes()))
}

pub struct ValidatedTarget {
    pub executable: PathBuf,
    startup_locks: Vec<File>,
}

impl ValidatedTarget {
    pub fn validate(executable: &Path, profile: &TargetProfile<'_>) -> Result<Self> {
        Self::validate_inner(executable, profile, false)
    }

    pub fn validate_for_setup(executable: &Path, profile: &TargetProfile<'_>) -> Result<Self> {
        Self::validate_inner(executable, profile, true)
    }

    fn validate_inner(
        executable: &Path,
        profile: &TargetProfile<'_>,
        allow_pending: bool,
    ) -> Result<Self> {
        let executable =
            full_path(executable).map_err(|error| format!("Cannot resolve -exe: {error}"))?;
        if !executable
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.eq_ignore_ascii_case("QQ.exe"))
        {
            return Err("PhantomLoaderQQNT requires -exe to name QQ.exe".into());
        }
        let root = executable.parent().unwrap();
        let selector_path = root.join("versions/config.json");
        let mut selector = locked_file(&selector_path)?;
        let selector_size = size(&selector, &selector_path)?;
        if selector_size == 0 || selector_size > MAX_SELECTOR_BYTES {
            return Err("versions/config.json must contain at most 1 MiB of JSON".into());
        }
        let mut json = vec![0; selector_size as usize];
        selector
            .read_exact(&mut json)
            .map_err(|error| format!("Cannot read {}: {error}", selector_path.display()))?;
        validate_selectors(&json, profile, allow_pending)?;
        // Setup atomically replaces the selector while retaining all pinned image locks.
        let mut startup_locks = if allow_pending {
            Vec::new()
        } else {
            vec![selector]
        };
        let mut buffer = vec![0; 1024 * 1024];
        for expected in profile.files {
            let path = root.join(expected.path);
            let mut file = locked_file(&path)?;
            let actual_bytes = size(&file, &path)?;
            let known_size = actual_bytes == expected.bytes
                || expected
                    .alternatives
                    .iter()
                    .any(|alternative| alternative.bytes == actual_bytes);
            if !known_size {
                return Err(format!("File size mismatch: {}", path.display()));
            }
            let mut hash = Sha256::new();
            loop {
                let read = file
                    .read(&mut buffer)
                    .map_err(|error| format!("Cannot read {}: {error}", path.display()))?;
                if read == 0 {
                    break;
                }
                hash.update(&buffer[..read]);
            }
            let actual_sha256 = format!("{:x}", hash.finalize());
            let matches_primary =
                actual_bytes == expected.bytes && actual_sha256 == expected.sha256;
            let matches_alternative = expected.alternatives.iter().any(|alternative| {
                actual_bytes == alternative.bytes && actual_sha256 == alternative.sha256
            });
            if !matches_primary && !matches_alternative {
                return Err(format!("SHA-256 mismatch: {}", path.display()));
            }
            startup_locks.push(file);
        }
        Ok(Self {
            executable,
            startup_locks,
        })
    }

    pub fn release_startup_locks(&mut self) {
        self.startup_locks.clear();
    }
}

fn locked_file(path: &Path) -> Result<File> {
    OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(path)
        .map_err(|error| format!("Cannot open {}: {error}", path.display()))
}

fn size(file: &File, path: &Path) -> Result<u64> {
    file.metadata()
        .map(|metadata| metadata.len())
        .map_err(|error| format!("Cannot size {}: {error}", path.display()))
}

pub fn read_payload(path: &Path) -> Result<Vec<u8>> {
    let mut file = locked_file(path)?;
    let size = size(&file, path)?;
    if size == 0 || size > 16 * 1024 * 1024 {
        return Err("payload size out of range".into());
    }
    let mut bytes = vec![0; size as usize];
    file.read_exact(&mut bytes)
        .map_err(|error| format!("ReadFile(payload) failed: {error}"))?;
    Ok(bytes)
}

#[cfg(test)]
mod setup_tests {
    use super::*;
    #[test]
    fn pending_update_clear_preserves_unknown_json_and_validates_native_selectors() {
        let profile = TargetProfile::supported();
        let json = format!(
            r#"{{"curVersion":"{}","baseVersion":"{}","buildId":"{}","readyVersion":"future-build","unknown":{{"large":1e999,"escaped":"\u0061"}}}}"#,
            profile.qq_version,
            profile.selector_bases[0].base_version,
            profile.selector_bases[0].build_id
        );
        assert!(validate_version_selector(json.as_bytes(), &profile).is_err());
        assert_eq!(
            validate_version_selector_for_setup(json.as_bytes(), &profile)
                .unwrap()
                .as_deref(),
            Some("future-build")
        );
        let cleared = clear_unsupported_pending_update(json.as_bytes(), &profile)
            .unwrap()
            .unwrap();
        assert_eq!(
            String::from_utf8(cleared.clone()).unwrap(),
            json.replace("future-build", "")
        );
        validate_version_selector(&cleared, &profile).unwrap();
        assert!(
            clear_unsupported_pending_update(&cleared, &profile)
                .unwrap()
                .is_none()
        );
    }
    #[test]
    fn setup_refuses_pending_installers_case_aliases_and_duplicate_fields() {
        let profile = TargetProfile::supported();
        let base = format!(
            r#""curVersion":"{}","baseVersion":"{}","buildId":"{}","readyVersion":"future-build""#,
            profile.qq_version,
            profile.selector_bases[0].base_version,
            profile.selector_bases[0].build_id
        );
        for extra in [
            r#","readyInstaller":"pending.exe""#,
            r#","ReadyInstaller":"""#,
            r#","readyVersion":"again""#,
            r#","x":1,"x":2"#,
        ] {
            let json = format!("{{{base}{extra}}}");
            assert!(
                clear_unsupported_pending_update(json.as_bytes(), &profile).is_err(),
                "{extra}"
            );
        }
        let json = format!("{{{base}}}").replace(profile.qq_version, "other-build");
        assert!(validate_version_selector_for_setup(json.as_bytes(), &profile).is_err());
    }
}
