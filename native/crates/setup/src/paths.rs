// SPDX-FileCopyrightText: 2026 movblock
// SPDX-License-Identifier: LGPL-3.0-or-later

use std::{
    cmp::Ordering,
    collections::BTreeSet,
    fs,
    os::windows::fs::MetadataExt,
    path::{Component, Path, PathBuf, Prefix},
};

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CompareStringOrdinal(
        left: *const u16,
        left_len: i32,
        right: *const u16,
        right_len: i32,
        ignore_case: i32,
    ) -> i32;
}

fn compare(left: &str, right: &str) -> Ordering {
    let left: Vec<u16> = left.encode_utf16().collect();
    let right: Vec<u16> = right.encode_utf16().collect();
    unsafe {
        CompareStringOrdinal(
            left.as_ptr(),
            left.len() as i32,
            right.as_ptr(),
            right.len() as i32,
            1,
        )
    }
    .cmp(&2)
}

#[derive(Eq)]
struct FileName(String);
impl PartialEq for FileName {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other).is_eq()
    }
}
impl PartialOrd for FileName {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for FileName {
    fn cmp(&self, other: &Self) -> Ordering {
        compare(&self.0, &other.0)
    }
}
use crate::Result;

pub fn absolute(path: &Path) -> Result<PathBuf> {
    if !path.is_absolute() {
        return Err(format!("An absolute path is required: {}", path.display()));
    }
    let mut result = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => match prefix.kind() {
                Prefix::Disk(_) | Prefix::UNC(_, _) => result.push(prefix.as_os_str()),
                _ => {
                    return Err(format!(
                        "Device paths are not supported: {}",
                        path.display()
                    ));
                }
            },
            Component::RootDir => result.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !result.pop() {
                    return Err("Path escapes its root".into());
                }
            }
            Component::Normal(name) => {
                validate_component(name.to_str().ok_or("Paths must contain valid Unicode")?)?;
                result.push(name);
            }
        }
    }
    if result.parent().is_none() {
        return Err(format!("A drive root cannot be used: {}", path.display()));
    }
    no_reparse(&result)?;
    Ok(result)
}

fn validate_component(part: &str) -> Result<()> {
    let stem = part.split('.').next().unwrap_or("").to_ascii_uppercase();
    let reserved = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || (stem.len() == 4
            && (stem.starts_with("COM") || stem.starts_with("LPT"))
            && matches!(stem.as_bytes()[3], b'1'..=b'9'));
    if part.is_empty()
        || part == "."
        || part == ".."
        || part.ends_with(['.', ' '])
        || reserved
        || part.chars().any(|c| c < ' ' || r#"<>:"|?*"#.contains(c))
    {
        return Err(format!("Unsafe path component: {part}"));
    }
    Ok(())
}

pub fn join(root: &Path, relative: &str) -> Result<PathBuf> {
    let mut result = root.to_path_buf();
    for part in relative.split(['/', '\\']) {
        validate_component(part)?;
        result.push(part);
    }
    no_reparse(&result)?;
    Ok(result)
}

pub fn no_reparse(path: &Path) -> Result<()> {
    for cursor in path.ancestors() {
        match fs::symlink_metadata(cursor) {
            Ok(metadata) if metadata.file_attributes() & 0x400 != 0 => {
                return Err(format!(
                    "Reparse points are not supported: {}",
                    cursor.display()
                ));
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(format!("Cannot inspect {}: {error}", cursor.display())),
        }
    }
    Ok(())
}

pub fn same(left: &Path, right: &Path) -> bool {
    compare(
        &left.to_string_lossy().replace('/', "\\"),
        &right.to_string_lossy().replace('/', "\\"),
    )
    .is_eq()
}

pub fn within(path: &Path, root: &Path) -> bool {
    path.ancestors().any(|ancestor| same(ancestor, root))
}

pub fn exists(path: &Path) -> Result<bool> {
    path.try_exists()
        .map_err(|error| format!("Cannot inspect {}: {error}", path.display()))
}

pub fn require_directory(path: &Path) -> Result<()> {
    no_reparse(path)?;
    if !fs::metadata(path)
        .map_err(|e| format!("Cannot inspect {}: {e}", path.display()))?
        .is_dir()
    {
        return Err(format!("Expected a directory: {}", path.display()));
    }
    Ok(())
}

pub fn files(root: &Path) -> Result<Vec<String>> {
    require_directory(root)?;
    let mut files = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(directory) = pending.pop() {
        for entry in fs::read_dir(&directory)
            .map_err(|e| format!("Cannot enumerate {}: {e}", directory.display()))?
        {
            let entry = entry.map_err(|e| e.to_string())?;
            let metadata = fs::symlink_metadata(entry.path()).map_err(|e| e.to_string())?;
            if metadata.file_attributes() & 0x400 != 0 {
                return Err(format!(
                    "Reparse points are not supported: {}",
                    entry.path().display()
                ));
            }
            if metadata.is_dir() {
                pending.push(entry.path());
            } else if metadata.is_file() {
                files.push(
                    entry
                        .path()
                        .strip_prefix(root)
                        .unwrap()
                        .to_str()
                        .ok_or("Paths must contain valid Unicode")?
                        .replace('\\', "/"),
                );
            } else {
                return Err(format!(
                    "Unsupported filesystem entry: {}",
                    entry.path().display()
                ));
            }
        }
    }
    Ok(files)
}

pub fn exact<'a>(
    actual: impl IntoIterator<Item = &'a str>,
    expected: impl IntoIterator<Item = &'a str>,
    description: &str,
) -> Result<()> {
    let mut expected_set = BTreeSet::new();
    for name in expected {
        if !expected_set.insert(FileName(name.to_owned())) {
            return Err(format!("Duplicate path in {description}: {name}"));
        }
    }
    let mut actual_set = BTreeSet::new();
    for name in actual {
        if !actual_set.insert(FileName(name.to_owned())) {
            return Err(format!("Duplicate path in {description}: {name}"));
        }
    }
    if actual_set != expected_set {
        return Err(format!(
            "{description} file inventory differs from the expected set"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_windows_aliases_and_escape_paths() {
        for relative in [
            "../outside",
            "a//b",
            "a/./b",
            "a/CON.txt",
            "a/Lpt9",
            "a/x:stream",
            "a/b.",
            "a/b ",
            "C:/elsewhere",
            "/root",
            "a/../b",
        ] {
            assert!(
                join(Path::new("C:/bundle"), relative).is_err(),
                "{relative}"
            );
        }
    }
    #[test]
    fn containment_observes_directory_boundaries() {
        assert!(within(Path::new("C:/QQ/Loader"), Path::new("c:/qq")));
        assert!(!within(Path::new("C:/QQ-other"), Path::new("C:/QQ")));
    }
    #[test]
    fn inventory_rejects_case_collisions() {
        assert!(exact(["a", "A"], ["a"], "test").is_err());
        assert!(exact(["a", "extra"], ["a"], "test").is_err());
    }
}
