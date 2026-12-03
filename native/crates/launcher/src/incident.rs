// SPDX-FileCopyrightText: 2026 movblock
// SPDX-License-Identifier: LGPL-3.0-or-later

use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{self, Cursor, Read, Seek, Write},
    os::windows::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use windows_sys::Win32::{
    Foundation::{ERROR_ALREADY_EXISTS, ERROR_FILE_EXISTS},
    Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_SHARE_READ, FILE_SHARE_WRITE, MoveFileExW,
    },
};
use zip::{CompressionMethod, DateTime, ZipArchive, ZipWriter, write::SimpleFileOptions};

use crate::{
    Result,
    process::{full_path, wide},
};

pub const ISSUE_DESTINATION: &str = "https://github.com/mlbv/PhantomLoaderQQNT/issues/new";
const MAX_METADATA_BYTES: u64 = 16384;
const MAX_FILETIME: u64 = 2_650_467_743_999_999_999;
static NEXT_TEMPORARY: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, Debug)]
pub struct ProcessIncident {
    pub process_id: u32,
    pub exit_code: u32,
    pub started_filetime: u64,
    pub exited_filetime: u64,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Metadata {
    pub build: String,
    pub wrapper_sha256: String,
    pub stage: String,
    pub task_type: u32,
    pub received_bytes: u64,
    pub captured_filetime: String,
    pub payload_file: String,
    pub payload_write_error: u32,
}

#[derive(Debug)]
pub struct Evidence {
    pub metadata: Metadata,
    pub payload_name: String,
    pub payload_bytes: u64,
    pub payload_sha256: String,
    pub metadata_name: String,
    pub metadata_bytes: u64,
    pub metadata_sha256: String,
}

#[derive(Debug)]
pub struct Archive {
    pub name: String,
    pub path: PathBuf,
    pub bytes: u64,
    pub sha256: String,
}

impl Archive {
    /// Hold the returned read handle throughout a user action to keep the verified ZIP unchanged.
    pub fn open_verified(&self) -> Result<VerifiedArchive> {
        let directories = lock_directory(self.path.parent().unwrap())?;
        let mut file = open_evidence(&self.path)?;
        let (bytes, sha256) = hash_stream(&mut file).map_err(|error| error.to_string())?;
        if bytes != self.bytes || sha256 != self.sha256 {
            return Err("The report ZIP has changed. Preserve the original captures and create a new report.".into());
        }
        Ok(VerifiedArchive {
            _file: file,
            _directories: directories,
        })
    }
}

pub struct VerifiedArchive {
    _file: File,
    _directories: Vec<File>,
}

#[derive(Debug)]
pub struct IncidentReport {
    pub process: ProcessIncident,
    pub summary: &'static str,
    pub evidence_status: &'static str,
    pub evidence_error: Option<String>,
    pub evidence: Option<Evidence>,
    pub archive: Option<Archive>,
}

impl IncidentReport {
    pub fn new(process: ProcessIncident) -> Result<Self> {
        let (summary, evidence_status) = match process.exit_code {
            platform::incident::CAPTURED => (
                "QQ terminated after the native DLVM capture signal.",
                "The local capture can be validated and packaged after confirmation.",
            ),
            platform::incident::DUMP_FAILED => (
                "QQ terminated after a DLVM capture write failure.",
                "No verified ZIP is available; the capture may be incomplete or missing.",
            ),
            platform::incident::ARM_FAILED => (
                "QQ terminated because the native DLVM capture guard could not be armed.",
                "No capture is confirmed. No ZIP was created.",
            ),
            _ => return Err("This exit code does not describe a capture incident.".into()),
        };
        Ok(Self {
            process,
            summary,
            evidence_status,
            evidence_error: None,
            evidence: None,
            archive: None,
        })
    }

    pub fn prepare(&mut self, capture_directory: &Path) {
        if self.process.exit_code != platform::incident::CAPTURED {
            return;
        }
        self.evidence_error = None;
        match self.package(capture_directory) {
            Ok(archive) => self.archive = Some(archive),
            Err(error) => {
                self.summary = "QQ terminated after the native DLVM capture signal.";
                self.evidence_status =
                    "The capture could not be validated or packaged. No ZIP is ready to attach.";
                self.evidence_error = Some(error);
                self.evidence = None;
                self.archive = None;
            }
        }
    }

    fn package(&mut self, capture_directory: &Path) -> Result<Archive> {
        let process = self.process;
        if process.process_id == 0
            || process.started_filetime == 0
            || process.started_filetime > process.exited_filetime
            || process.exited_filetime > MAX_FILETIME
        {
            return Err("The process lifetime is invalid.".into());
        }
        let directory = normalized_directory(capture_directory)?;
        let _directories = lock_directory(&directory)?;
        let candidate = select_candidate(&directory, process)?;
        let payload_name = format!("{}.bin", candidate.0);
        let metadata_name = format!("{}.json", candidate.0);
        let mut payload = open_evidence(&directory.join(&payload_name))?;
        let mut metadata_file = open_evidence(&directory.join(&metadata_name))?;
        let metadata = read_metadata(&mut metadata_file, &payload_name, candidate.1)?;
        let payload_bytes = payload
            .metadata()
            .map_err(|_| "The matching sample is unreadable.")?
            .len();
        if payload_bytes != metadata.received_bytes {
            return Err("The payload length differs from received_bytes.".into());
        }
        let mut canonical = serde_json::to_vec(&metadata).map_err(|error| error.to_string())?;
        canonical.push(b'\n');
        let (_, payload_sha256) =
            hash_stream(&mut payload).map_err(|_| "The matching sample is unreadable.")?;
        self.evidence = Some(Evidence {
            metadata,
            payload_name,
            payload_bytes,
            payload_sha256,
            metadata_name,
            metadata_bytes: canonical.len() as u64,
            metadata_sha256: hash_bytes(&canonical),
        });
        self.summary = "A DLVM payload was saved locally and QQ terminated.";
        self.evidence_status = "The sample and metadata were validated. Raw sample bytes were not executed or decoded.";
        let report_text = format!(
            "{}\n\nArchive contents: sample .bin, validated metadata .json, and this report.txt only.\nNo full dumps, logs, account data, or local profile paths are included by the reporter.\nThe raw sample may itself contain sensitive data. Review it before public submission.\n",
            self.details()
        );
        let evidence = self.evidence.as_ref().unwrap();
        let report_sha256 = hash_bytes(report_text.as_bytes());
        let expected = [
            (
                evidence.payload_name.as_str(),
                payload_bytes,
                evidence.payload_sha256.as_str(),
            ),
            (
                evidence.metadata_name.as_str(),
                canonical.len() as u64,
                evidence.metadata_sha256.as_str(),
            ),
            (
                "report.txt",
                report_text.len() as u64,
                report_sha256.as_str(),
            ),
        ];
        let reports = directory.join("reports");
        match fs::create_dir(&reports) {
            Ok(()) => (),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
            Err(_) => return Err("The local report directory could not be created.".into()),
        }
        let _reports_directory = lock_directory(&reports)?;
        let (temporary, mut file) = TemporaryArchive::new(&reports)?;
        {
            let mut zip = ZipWriter::new(&mut file);
            payload.rewind().map_err(|error| error.to_string())?;
            add_entry(
                &mut zip,
                &evidence.payload_name,
                &mut payload,
                payload_bytes,
            )?;
            add_entry(
                &mut zip,
                &evidence.metadata_name,
                &mut Cursor::new(&canonical),
                canonical.len() as u64,
            )?;
            add_entry(
                &mut zip,
                "report.txt",
                &mut Cursor::new(report_text.as_bytes()),
                report_text.len() as u64,
            )?;
            zip.finish()
                .map_err(|_| "The local ZIP could not be finished.")?;
        }
        file.flush()
            .map_err(|_| "The local ZIP could not be flushed.")?;
        file.rewind().map_err(|error| error.to_string())?;
        verify_zip(&mut file, &expected)?;
        file.rewind().map_err(|error| error.to_string())?;
        let (bytes, sha256) =
            hash_stream(&mut file).map_err(|_| "The local ZIP could not be hashed.")?;
        drop(file);
        let name = format!("dlvm-report-{sha256}.zip");
        let path = reports.join(&name);
        let archive = Archive {
            name,
            path,
            bytes,
            sha256,
        };
        let source = wide(temporary.path.as_os_str())?;
        let destination = wide(archive.path.as_os_str())?;
        if unsafe { MoveFileExW(source.as_ptr(), destination.as_ptr(), 0) } == 0 {
            let error = io::Error::last_os_error();
            if !matches!(error.raw_os_error(), Some(code) if code == ERROR_ALREADY_EXISTS as i32 || code == ERROR_FILE_EXISTS as i32)
            {
                return Err("The verified ZIP could not be moved to its final filename.".into());
            }
        }
        archive.open_verified()?;
        Ok(archive)
    }

    pub fn details(&self) -> String {
        let mut text = format!(
            "PhantomLoaderQQNT DLVM incident\n\n{}\nProcess ID: {}; exit code: 0x{:08X}\nPhantomLoaderQQNT release: {}\nDistribution profile SHA-256: {}\nEvidence: {}",
            self.summary,
            self.process.process_id,
            self.process.exit_code,
            platform::profile::PLATFORM_VERSION,
            platform::profile::PROFILE_SHA256,
            self.evidence_status,
        );
        if let Some(error) = &self.evidence_error {
            text.push_str(&format!("\nDetails: {error}"));
        }
        if let Some(evidence) = &self.evidence {
            let metadata = &evidence.metadata;
            text.push_str(&format!(
                "\nQQNT build: {}\nWrapper SHA-256: {}\nCapture stage: {}; task type: {}\nCapture FILETIME: {}\nSample: {} ({} bytes)\nSample SHA-256: {}\nMetadata: {} ({} bytes, validated JSON)\nMetadata SHA-256: {}",
                metadata.build, metadata.wrapper_sha256, metadata.stage, metadata.task_type,
                metadata.captured_filetime, evidence.payload_name, evidence.payload_bytes,
                evidence.payload_sha256, evidence.metadata_name, evidence.metadata_bytes, evidence.metadata_sha256,
            ));
        }
        text
    }

    pub fn issue_uri(&self) -> String {
        let mut title = "DLVM capture incident".to_owned();
        if let Some(evidence) = &self.evidence {
            title.push_str(&format!(
                " - {} - {} - {}",
                evidence.metadata.build,
                evidence.metadata.stage,
                &evidence.payload_sha256[..12]
            ));
        }
        let mut body = format!("{}\n\n", self.details());
        if let Some(archive) = &self.archive {
            body.push_str(&format!(
                "Attach ZIP: {}\nZIP bytes: {}\nZIP SHA-256: {}\n",
                archive.name, archive.bytes, archive.sha256
            ));
        }
        body.push_str("\nPlease add what you were doing when QQ closed.\n\nPublic submission: this issue and any attachment will be public. Review the raw sample for sensitive data before attaching it. Nothing has been uploaded automatically.\n");
        format!(
            "{ISSUE_DESTINATION}?title={}&body={}",
            uri_component(&title),
            uri_component(&body)
        )
    }
}

pub fn checked_directory(path: &Path) -> Result<PathBuf> {
    let path = normalized_directory(path)?;
    lock_directory(&path)?;
    Ok(path)
}

fn normalized_directory(path: &Path) -> Result<PathBuf> {
    if !path.is_absolute() {
        return Err("-capture-directory requires an absolute directory path".into());
    }
    full_path(path)
}

fn lock_directory(path: &Path) -> Result<Vec<File>> {
    let mut handles = Vec::new();
    for ancestor in path.ancestors().collect::<Vec<_>>().into_iter().rev() {
        let file = OpenOptions::new().read(true).share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(ancestor).map_err(|_| "Capture directories must be readable ordinary directories without reparse points.")?;
        let metadata = file
            .metadata()
            .map_err(|_| "The capture directory is unreadable.")?;
        if !metadata.is_dir() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(
                "Capture directories must be ordinary directories without reparse points.".into(),
            );
        }
        handles.push(file);
    }
    Ok(handles)
}

fn open_evidence(path: &Path) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(|_| "The matching sample, metadata, or ZIP is missing or unreadable.")?;
    let metadata = file
        .metadata()
        .map_err(|_| "Capture evidence is unreadable.")?;
    if !metadata.is_file() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err("Capture evidence must be ordinary files without reparse points.".into());
    }
    Ok(file)
}

fn select_candidate(directory: &Path, process: ProcessIncident) -> Result<(String, u64)> {
    let mut candidates = BTreeMap::new();
    for entry in fs::read_dir(directory).map_err(|_| "The capture directory could not be read.")? {
        let entry = entry.map_err(|_| "The capture directory could not be read.")?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let Some((stem, filetime, process_id)) = capture_name(name) else {
            continue;
        };
        if process_id == process.process_id
            && (process.started_filetime..=process.exited_filetime).contains(&filetime)
        {
            candidates.insert(stem.to_owned(), filetime);
        }
    }
    if candidates.len() != 1 {
        return Err("Expected one matching sample/metadata pair within this process lifetime; no older or ambiguous pair can be attached.".into());
    }
    Ok(candidates.into_iter().next().unwrap())
}

fn capture_name(name: &str) -> Option<(&str, u64, u32)> {
    let (stem, extension) = name.rsplit_once('.')?;
    if !matches!(extension, "bin" | "json") {
        return None;
    }
    let mut fields = stem.strip_prefix("dlvm-")?.split('-');
    let ticks = fields.next()?;
    let owner = fields.next()?;
    let thread = fields.next()?;
    if fields.next().is_some() || !decimal(ticks, 19) || !decimal(owner, 10) || !decimal(thread, 10)
    {
        return None;
    }
    let filetime = ticks.parse().ok()?;
    let process_id = owner.parse().ok()?;
    thread.parse::<u32>().ok()?;
    Some((stem, filetime, process_id))
}

fn decimal(value: &str, maximum_digits: usize) -> bool {
    !value.is_empty()
        && value.len() <= maximum_digits
        && !value.starts_with('0')
        && value.bytes().all(|byte| byte.is_ascii_digit())
}

fn read_metadata(file: &mut File, payload_name: &str, filetime: u64) -> Result<Metadata> {
    let length = file
        .metadata()
        .map_err(|_| "Capture metadata is unreadable.")?
        .len();
    if length == 0 || length > MAX_METADATA_BYTES {
        return Err("Capture metadata has an invalid size.".into());
    }
    let mut bytes = Vec::with_capacity(length as usize);
    file.read_to_end(&mut bytes)
        .map_err(|_| "Capture metadata is unreadable.")?;
    let bytes = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&bytes);
    let metadata: Metadata = serde_json::from_slice(bytes).map_err(
        |_| "Capture metadata is malformed or contains unexpected fields or field types.",
    )?;
    let build = metadata.build.as_bytes();
    if build.is_empty()
        || build.len() > 64
        || !build[0].is_ascii_alphanumeric()
        || !build
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || b".+_-".contains(byte))
        || metadata.wrapper_sha256.len() != 64
        || !metadata
            .wrapper_sha256
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        || metadata.received_bytes > i64::MAX as u64
        || metadata.captured_filetime != filetime.to_string()
        || metadata.payload_file != payload_name
        || metadata.payload_write_error != 0
        || !matches!(
            (metadata.stage.as_str(), metadata.task_type),
            ("execute", 0) | ("receive" | "receive-grow", 15 | 16)
        )
    {
        return Err(
            "Capture metadata fields disagree with the capture name, size, stage, or write result."
                .into(),
        );
    }
    Ok(metadata)
}

fn hash_bytes(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn hash_stream(source: &mut impl Read) -> io::Result<(u64, String)> {
    let mut hash = Sha256::new();
    let mut count = 0;
    let mut buffer = [0; 65536];
    loop {
        let length = source.read(&mut buffer)?;
        if length == 0 {
            break;
        }
        hash.update(&buffer[..length]);
        count += length as u64;
    }
    Ok((count, format!("{:x}", hash.finalize())))
}

fn add_entry<W: Write + Seek>(
    zip: &mut ZipWriter<W>,
    name: &str,
    source: &mut impl Read,
    bytes: u64,
) -> Result<()> {
    let options = SimpleFileOptions::default()
        .compression_method(CompressionMethod::Stored)
        .last_modified_time(DateTime::from_date_and_time(1980, 1, 1, 0, 0, 0).unwrap())
        .large_file(bytes >= u32::MAX as u64);
    zip.start_file(name, options)
        .map_err(|_| "A ZIP entry could not be created.")?;
    io::copy(source, zip).map_err(|_| "Capture evidence could not be copied into the ZIP.")?;
    Ok(())
}

fn verify_zip(file: &mut File, expected: &[(&str, u64, &str)]) -> Result<()> {
    let mut archive =
        ZipArchive::new(file).map_err(|_| "The report ZIP could not be read for verification.")?;
    if archive.len() != expected.len() {
        return Err("The ZIP has an unexpected file inventory.".into());
    }
    let mut seen = Vec::new();
    for index in 0..archive.len() {
        let mut entry = archive
            .by_index(index)
            .map_err(|_| "The ZIP entry is unreadable.")?;
        let entry_name = entry
            .name()
            .map_err(|_| "The ZIP entry name is invalid.")?
            .into_owned();
        let Some((name, bytes, hash)) = expected.iter().find(|(name, _, _)| *name == entry_name)
        else {
            return Err("The ZIP has an unexpected entry.".into());
        };
        if seen.contains(name) || entry.size() != *bytes {
            return Err("The ZIP has a repeated entry or incorrect size.".into());
        }
        seen.push(*name);
        let (actual_bytes, actual_hash) =
            hash_stream(&mut entry).map_err(|_| "The ZIP entry could not be verified.")?;
        if actual_bytes != *bytes || actual_hash != *hash {
            return Err("The ZIP entry differs from the captured file.".into());
        }
    }
    Ok(())
}

struct TemporaryArchive {
    path: PathBuf,
}

impl TemporaryArchive {
    fn new(directory: &Path) -> Result<(Self, File)> {
        let time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|error| error.to_string())?
            .as_nanos();
        let serial = NEXT_TEMPORARY.fetch_add(1, Ordering::Relaxed);
        let path = directory.join(format!(
            ".incident-{}-{time}-{serial}.tmp",
            std::process::id()
        ));
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .share_mode(0)
            .open(&path)
            .map_err(|_| "The local ZIP could not be created.")?;
        Ok((Self { path }, file))
    }
}

impl Drop for TemporaryArchive {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn uri_component(text: &str) -> String {
    let mut encoded = String::new();
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            encoded.push(byte as char);
        } else {
            use std::fmt::Write;
            write!(encoded, "%{byte:02X}").unwrap();
        }
    }
    encoded
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    const STARTED: u64 = 133_700_000_000_000_000;
    const CAPTURED: u64 = STARTED + 10_000;
    const ENDED: u64 = STARTED + 20_000;
    const SAMPLE: &[u8] = &[0, 1, 2, 255, 10, 128];

    struct Fixture {
        directory: PathBuf,
    }

    impl Fixture {
        fn new() -> Self {
            let serial = NEXT_TEMPORARY.fetch_add(1, Ordering::Relaxed);
            let time = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let directory = std::env::temp_dir().join(format!(
                "phantom-incident-{}-{time}-{serial} ' [捕获]",
                std::process::id()
            ));
            fs::create_dir(&directory).unwrap();
            Self { directory }
        }

        fn pair(
            &self,
            filetime: u64,
            process_id: u32,
            thread: u32,
            sample: &[u8],
        ) -> (PathBuf, PathBuf, Value) {
            let stem = format!("dlvm-{filetime}-{process_id}-{thread}");
            let payload_name = format!("{stem}.bin");
            let metadata = json!({
                "build": "9.9.33-52230", "wrapper_sha256": "a".repeat(64), "stage": "receive", "task_type": 15,
                "received_bytes": sample.len(), "captured_filetime": filetime.to_string(),
                "payload_file": payload_name, "payload_write_error": 0,
            });
            let payload = self.directory.join(payload_name);
            let metadata_path = self.directory.join(format!("{stem}.json"));
            fs::write(&payload, sample).unwrap();
            fs::write(&metadata_path, serde_json::to_vec(&metadata).unwrap()).unwrap();
            (payload, metadata_path, metadata)
        }

        fn report(&self, exit_code: u32) -> IncidentReport {
            let mut report = IncidentReport::new(ProcessIncident {
                process_id: 4242,
                exit_code,
                started_filetime: STARTED,
                exited_filetime: ENDED,
            })
            .unwrap();
            report.prepare(&self.directory);
            report
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.directory).unwrap();
        }
    }

    #[test]
    fn valid_archive_has_exact_inventory_stable_hash_and_preserves_originals() {
        let fixture = Fixture::new();
        let (payload, metadata_path, _) = fixture.pair(CAPTURED, 4242, 100, SAMPLE);
        let original_json = fs::read(&metadata_path).unwrap();
        fs::write(fixture.directory.join("private-account.log"), "private").unwrap();
        let report = fixture.report(platform::incident::CAPTURED);
        assert!(
            report.evidence_error.is_none(),
            "{:?}",
            report.evidence_error
        );
        let archive = report.archive.as_ref().unwrap();
        assert_eq!(archive.name, format!("dlvm-report-{}.zip", archive.sha256));
        assert_eq!(
            hash_bytes(&fs::read(&archive.path).unwrap()),
            archive.sha256
        );
        let verified = archive.open_verified().unwrap();
        let mut zip = ZipArchive::new(File::open(&archive.path).unwrap()).unwrap();
        assert_eq!(zip.len(), 3);
        let mut entries = BTreeMap::new();
        for index in 0..zip.len() {
            let mut entry = zip.by_index(index).unwrap();
            assert_eq!(entry.last_modified().unwrap().year(), 1980);
            let mut bytes = Vec::new();
            entry.read_to_end(&mut bytes).unwrap();
            entries.insert(entry.name().unwrap().into_owned(), bytes);
        }
        drop(zip);
        drop(verified);
        assert_eq!(
            entries[payload.file_name().unwrap().to_str().unwrap()],
            SAMPLE
        );
        let evidence = report.evidence.as_ref().unwrap();
        let json = &entries[&evidence.metadata_name];
        assert_eq!(json.last(), Some(&b'\n'));
        assert_eq!(hash_bytes(json), evidence.metadata_sha256);
        let canonical: Value = serde_json::from_slice(json).unwrap();
        assert_eq!(canonical["payload_file"], evidence.payload_name);
        assert_eq!(canonical["received_bytes"], SAMPLE.len());
        let text = std::str::from_utf8(&entries["report.txt"]).unwrap();
        assert!(text.contains(platform::profile::PLATFORM_VERSION));
        assert!(text.contains(platform::profile::PROFILE_SHA256));
        assert!(text.contains("sensitive data"));
        assert!(!text.contains(fixture.directory.to_str().unwrap()));
        assert!(!text.contains("private-account"));
        let repeated = fixture.report(platform::incident::CAPTURED);
        assert_eq!(repeated.archive.as_ref().unwrap().sha256, archive.sha256);
        assert_eq!(
            fs::read_dir(fixture.directory.join("reports"))
                .unwrap()
                .count(),
            1
        );
        assert_eq!(fs::read(payload).unwrap(), SAMPLE);
        assert_eq!(fs::read(metadata_path).unwrap(), original_json);
        let uri = report.issue_uri();
        assert!(uri.starts_with("https://github.com/mlbv/PhantomLoaderQQNT/issues/new?title="));
        assert!(uri.contains("&body="));
        assert!(uri.contains("9.9.33-52230"));
        assert!(uri.contains(&evidence.payload_sha256[..12]));
        assert!(uri.contains(&archive.name));
        assert!(uri.contains(&archive.sha256));
        assert!(uri.contains("will%20be%20public"));
        assert!(!uri.contains(&uri_component(fixture.directory.to_str().unwrap())));
    }

    #[test]
    fn pid_lifetime_and_pair_ambiguity_control_attachment() {
        let fixture = Fixture::new();
        fixture.pair(CAPTURED, 4242, 100, SAMPLE);
        fixture.pair(CAPTURED, 4243, 100, SAMPLE);
        fixture.pair(STARTED - 1, 4242, 100, SAMPLE);
        fixture.pair(ENDED + 1, 4242, 100, SAMPLE);
        assert!(
            fixture
                .report(platform::incident::CAPTURED)
                .archive
                .is_some()
        );
        fixture.pair(CAPTURED, 4242, 101, SAMPLE);
        let ambiguous = fixture.report(platform::incident::CAPTURED);
        assert!(ambiguous.archive.is_none());
        assert!(ambiguous.evidence.is_none());
        for (filetime, owner) in [(STARTED - 1, 4242), (ENDED + 1, 4242), (CAPTURED, 4243)] {
            let fixture = Fixture::new();
            fixture.pair(filetime, owner, 100, SAMPLE);
            assert!(
                fixture
                    .report(platform::incident::CAPTURED)
                    .archive
                    .is_none()
            );
        }
    }

    #[test]
    fn failure_statuses_preserve_factual_details_without_creating_reports() {
        for code in [
            platform::incident::DUMP_FAILED,
            platform::incident::ARM_FAILED,
        ] {
            let fixture = Fixture::new();
            fixture.pair(CAPTURED, 4242, 100, SAMPLE);
            let report = fixture.report(code);
            assert!(report.archive.is_none());
            assert!(report.evidence.is_none());
            assert!(!fixture.directory.join("reports").exists());
            assert_eq!(report.process.exit_code, code);
            assert!(
                report
                    .summary
                    .contains(if code == platform::incident::DUMP_FAILED {
                        "write failure"
                    } else {
                        "could not be armed"
                    })
            );
        }
        assert!(
            IncidentReport::new(ProcessIncident {
                process_id: 4242,
                exit_code: 0,
                started_filetime: STARTED,
                exited_filetime: ENDED
            })
            .is_err()
        );
    }

    #[test]
    fn metadata_schema_types_values_and_payload_sizes_are_strict() {
        let invalid = [
            ("received_bytes", json!("6")),
            ("received_bytes", json!(true)),
            ("received_bytes", json!(-1)),
            ("received_bytes", json!(6.5)),
            ("received_bytes", json!(10)),
            ("received_bytes", json!(i64::MAX as u64 + 1)),
            ("task_type", json!("15")),
            ("task_type", json!(14)),
            ("task_type", json!(u32::MAX as u64 + 1)),
            ("captured_filetime", json!(CAPTURED)),
            ("captured_filetime", json!((CAPTURED + 1).to_string())),
            ("payload_write_error", json!("0")),
            ("payload_write_error", json!(5)),
            ("stage", json!("execute")),
            ("stage", json!("unknown")),
            ("build", json!("private\ntext")),
            ("wrapper_sha256", json!("A".repeat(64))),
            ("payload_file", json!("../outside.bin")),
            ("payload_file", json!("C:\\private.bin")),
            ("account_path", json!("private")),
        ];
        for (field, value) in invalid {
            let fixture = Fixture::new();
            let (_, path, mut metadata) = fixture.pair(CAPTURED, 4242, 100, SAMPLE);
            metadata[field] = value;
            fs::write(path, serde_json::to_vec(&metadata).unwrap()).unwrap();
            let report = fixture.report(platform::incident::CAPTURED);
            assert!(report.archive.is_none(), "accepted {field}");
            assert!(report.evidence.is_none());
            assert!(!fixture.directory.join("reports").exists());
        }
        for raw in ["{\"payload_file\":", "[]", &" ".repeat(16385)] {
            let fixture = Fixture::new();
            let (_, path, _) = fixture.pair(CAPTURED, 4242, 100, SAMPLE);
            fs::write(path, raw).unwrap();
            assert!(
                fixture
                    .report(platform::incident::CAPTURED)
                    .archive
                    .is_none()
            );
        }
        let fixture = Fixture::new();
        let (_, path, mut metadata) = fixture.pair(CAPTURED, 4242, 100, SAMPLE);
        metadata.as_object_mut().unwrap().remove("build");
        fs::write(path, serde_json::to_vec(&metadata).unwrap()).unwrap();
        assert!(
            fixture
                .report(platform::incident::CAPTURED)
                .archive
                .is_none()
        );
    }

    #[test]
    fn empty_execute_and_receive_grow_captures_are_valid() {
        for (stage, task_type, sample) in [("execute", 0, &[][..]), ("receive-grow", 16, SAMPLE)] {
            let fixture = Fixture::new();
            let (_, path, mut metadata) = fixture.pair(CAPTURED, 4242, 100, sample);
            metadata["stage"] = json!(stage);
            metadata["task_type"] = json!(task_type);
            fs::write(path, serde_json::to_vec(&metadata).unwrap()).unwrap();
            let report = fixture.report(platform::incident::CAPTURED);
            assert!(report.archive.is_some(), "{:?}", report.evidence_error);
            assert_eq!(report.evidence.unwrap().payload_bytes, sample.len() as u64);
        }
    }

    #[test]
    fn missing_files_and_invalid_lifetime_cannot_produce_an_attachment() {
        for remove_payload in [true, false] {
            let fixture = Fixture::new();
            let (payload, metadata, _) = fixture.pair(CAPTURED, 4242, 100, SAMPLE);
            fs::remove_file(if remove_payload { payload } else { metadata }).unwrap();
            assert!(
                fixture
                    .report(platform::incident::CAPTURED)
                    .archive
                    .is_none()
            );
        }
        let fixture = Fixture::new();
        fixture.pair(CAPTURED, 4242, 100, SAMPLE);
        for (started, ended) in [(0, ENDED), (ENDED + 1, ENDED), (STARTED, MAX_FILETIME + 1)] {
            let mut report = IncidentReport::new(ProcessIncident {
                process_id: 4242,
                exit_code: platform::incident::CAPTURED,
                started_filetime: started,
                exited_filetime: ended,
            })
            .unwrap();
            report.prepare(&fixture.directory);
            assert!(report.archive.is_none());
        }
        assert!(checked_directory(Path::new(".\\captures")).is_err());
    }

    #[test]
    fn changed_archive_is_rejected_before_user_actions_and_repackaging() {
        let fixture = Fixture::new();
        fixture.pair(CAPTURED, 4242, 100, SAMPLE);
        let report = fixture.report(platform::incident::CAPTURED);
        let archive = report.archive.as_ref().unwrap();
        OpenOptions::new()
            .append(true)
            .open(&archive.path)
            .unwrap()
            .write_all(&[1])
            .unwrap();
        assert!(archive.open_verified().is_err());
        let repeated = fixture.report(platform::incident::CAPTURED);
        assert!(repeated.archive.is_none());
        assert!(repeated.evidence.is_none());
        assert_eq!(
            fs::read_dir(fixture.directory.join("reports"))
                .unwrap()
                .count(),
            1
        );
    }
}
