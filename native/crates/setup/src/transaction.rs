// SPDX-FileCopyrightText: 2026 movblock
// SPDX-License-Identifier: LGPL-3.0-or-later

use super::{bundle, paths};
use crate::{Result, os};
use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
};

enum Undo {
    Move {
        from: PathBuf,
        to: PathBuf,
    },
    RemoveFile(PathBuf),
    RemoveTree(PathBuf),
    Replace {
        destination: PathBuf,
        before: Vec<u8>,
        after_hash: String,
        backup: PathBuf,
    },
}
#[derive(Default)]
pub struct Transaction {
    undo: Vec<Undo>,
    cleanup: Vec<PathBuf>,
}

pub fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| format!("Cannot create {}: {e}", path.display()))?;
    file.write_all(bytes)
        .and_then(|_| file.sync_all())
        .map_err(|e| format!("Cannot write {}: {e}", path.display()))
}

pub fn rename(source: &Path, destination: &Path) -> Result<()> {
    if paths::exists(destination)? {
        return Err(format!(
            "Destination is occupied: {}",
            destination.display()
        ));
    }
    fs::rename(source, destination).map_err(|e| {
        format!(
            "Cannot move {} to {}: {e}",
            source.display(),
            destination.display()
        )
    })
}

impl Transaction {
    pub fn temporary(&mut self, path: &Path) {
        self.cleanup.push(path.to_owned());
    }
    pub fn retire(&mut self, source: &Path, destination: &Path) -> Result<()> {
        self.move_path(source, destination)?;
        self.temporary(destination);
        Ok(())
    }
    pub fn move_path(&mut self, source: &Path, destination: &Path) -> Result<()> {
        rename(source, destination)?;
        self.undo.push(Undo::Move {
            from: destination.to_owned(),
            to: source.to_owned(),
        });
        Ok(())
    }
    pub fn create_file(&mut self, path: &Path, bytes: &[u8]) -> Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|e| format!("Cannot create {}: {e}", path.display()))?;
        self.undo.push(Undo::RemoveFile(path.to_owned()));
        file.write_all(bytes)
            .and_then(|_| file.sync_all())
            .map_err(|e| format!("Cannot write {}: {e}", path.display()))
    }
    pub fn create_directory(&mut self, path: &Path) -> Result<()> {
        fs::create_dir(path).map_err(|e| format!("Cannot create {}: {e}", path.display()))?;
        self.undo.push(Undo::RemoveTree(path.to_owned()));
        Ok(())
    }
    pub fn replace(
        &mut self,
        source: &Path,
        destination: &Path,
        backup: &Path,
        before: &[u8],
        after: &[u8],
    ) -> Result<()> {
        if bundle::read(destination)? != before {
            return Err(format!(
                "The file changed before replacement: {}",
                destination.display()
            ));
        }
        self.temporary(backup);
        self.undo.push(Undo::Replace {
            destination: destination.to_owned(),
            before: before.to_vec(),
            after_hash: bundle::hash(after),
            backup: backup.to_owned(),
        });
        os::replace_file(source, destination, Some(backup))?;
        if bundle::read(backup)? != before || bundle::read(destination)? != after {
            return Err(format!(
                "Atomic replacement could not be verified: {}",
                destination.display()
            ));
        }
        Ok(())
    }
    pub fn finish(mut self, outcome: Result<()>) -> Result<()> {
        if let Err(failure) = outcome {
            for undo in self.undo.iter().rev() {
                let recovered = match undo {
                    Undo::Move { from, to } => rename(from, to),
                    Undo::RemoveFile(path) => fs::remove_file(path)
                        .map_err(|e| format!("Cannot roll back {}: {e}", path.display())),
                    Undo::RemoveTree(path) => fs::remove_dir_all(path)
                        .map_err(|e| format!("Cannot roll back {}: {e}", path.display())),
                    Undo::Replace {
                        destination,
                        before,
                        after_hash,
                        backup,
                    } => restore(destination, before, after_hash, backup),
                };
                if let Err(recovery) = recovered {
                    return Err(format!(
                        "{failure}. Rollback stopped: {recovery}. Recovery assets were retained"
                    ));
                }
            }
            self.clean()?;
            return Err(format!("{failure}. Transaction changes were rolled back"));
        }
        self.undo.clear();
        self.clean()
    }
    fn clean(&mut self) -> Result<()> {
        for path in &self.cleanup {
            if paths::exists(path)? {
                paths::no_reparse(path)?;
                if path.is_dir() {
                    fs::remove_dir_all(path).map_err(|e| {
                        format!("Cannot remove temporary directory {}: {e}", path.display())
                    })?;
                } else {
                    fs::remove_file(path).map_err(|e| {
                        format!("Cannot remove temporary file {}: {e}", path.display())
                    })?;
                }
            }
        }
        Ok(())
    }
}

fn restore(destination: &Path, before: &[u8], after_hash: &str, backup: &Path) -> Result<()> {
    let backup_bytes = if paths::exists(backup)? {
        Some(bundle::read(backup)?)
    } else {
        None
    };
    let previous = backup_bytes.as_deref().unwrap_or(before);
    let exists = paths::exists(destination)?;
    if exists {
        let actual = bundle::read(destination)?;
        if actual == previous {
            return Ok(());
        }
        if bundle::hash(&actual) != after_hash {
            return Err(format!(
                "The replacement destination changed: {}",
                destination.display()
            ));
        }
    }
    let temporary = backup.with_extension("restore");
    let displaced = backup.with_extension("displaced");
    write_new(&temporary, previous)?;
    if exists {
        os::replace_file(&temporary, destination, Some(&displaced))?;
        if bundle::hash(&bundle::read(&displaced)?) != after_hash {
            return Err(format!(
                "The destination changed while undoing the replacement: {}",
                destination.display()
            ));
        }
    } else {
        rename(&temporary, destination)?;
    }
    if bundle::read(destination)? != previous {
        return Err(format!(
            "Restored contents differ: {}",
            destination.display()
        ));
    }
    if paths::exists(&displaced)? {
        fs::remove_file(&displaced).map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn failed_install_rolls_back_package_and_published_assets() {
        let root = std::env::temp_dir().join(format!(
            "phantom-transaction-{}",
            os::unique_token().unwrap()
        ));
        fs::create_dir(&root).unwrap();
        let package = root.join("package.json");
        let replacement = root.join("package.tmp");
        let backup = root.join("package.bak");
        fs::write(&package, b"original").unwrap();
        fs::write(&replacement, b"modified").unwrap();
        let mut transaction = Transaction::default();
        transaction
            .create_directory(&root.join("installation"))
            .unwrap();
        transaction
            .create_file(&root.join("bootstrap.js"), b"bootstrap")
            .unwrap();
        transaction
            .replace(&replacement, &package, &backup, b"original", b"modified")
            .unwrap();
        assert!(transaction.finish(Err("injected failure".into())).is_err());
        assert_eq!(fs::read(&package).unwrap(), b"original");
        assert!(!root.join("installation").exists());
        assert!(!root.join("bootstrap.js").exists());
        assert!(!backup.exists());
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn rollback_restores_the_actual_bytes_displaced_by_replacement() {
        let root =
            std::env::temp_dir().join(format!("phantom-displaced-{}", os::unique_token().unwrap()));
        fs::create_dir(&root).unwrap();
        let package = root.join("package.json");
        let replacement = root.join("package.tmp");
        let backup = root.join("package.bak");
        fs::write(&package, b"original").unwrap();
        fs::write(&replacement, b"modified").unwrap();
        let mut transaction = Transaction::default();
        transaction
            .replace(&replacement, &package, &backup, b"original", b"modified")
            .unwrap();
        // Model the bytes ReplaceFileW saves when an edit lands after preflight.
        fs::write(&backup, b"concurrent edit").unwrap();
        let failure = transaction
            .finish(Err("backup differs".into()))
            .unwrap_err();
        assert!(failure.contains("rolled back"), "{failure}");
        assert_eq!(fs::read(&package).unwrap(), b"concurrent edit");
        assert!(!backup.exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn racing_package_edit_is_preserved_and_recovery_assets_retained() {
        let root =
            std::env::temp_dir().join(format!("phantom-conflict-{}", os::unique_token().unwrap()));
        fs::create_dir(&root).unwrap();
        let package = root.join("package.json");
        let replacement = root.join("package.tmp");
        let backup = root.join("package.bak");
        fs::write(&package, b"original").unwrap();
        fs::write(&replacement, b"modified").unwrap();
        let mut transaction = Transaction::default();
        transaction
            .replace(&replacement, &package, &backup, b"original", b"modified")
            .unwrap();
        fs::write(&package, b"third party").unwrap();
        assert!(
            transaction
                .finish(Err("injected failure".into()))
                .unwrap_err()
                .contains("Recovery assets were retained")
        );
        assert_eq!(fs::read(&package).unwrap(), b"third party");
        assert_eq!(fs::read(&backup).unwrap(), b"original");
        fs::remove_dir_all(root).unwrap();
    }
}
