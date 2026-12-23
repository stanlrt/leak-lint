//! Walks the files and collects the findings.

use std::fs;
use std::path::{Path, PathBuf};

use globset::GlobSet;
use rayon::prelude::*;
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::config::Config;
use crate::deny::Denylist;
use crate::secrets::Secrets;
use crate::shapes::Shapes;

const BINARY_SNIFF_BYTES: usize = 8000;
const BINARY_EXTENSIONS: [&str; 13] = [
    "png", "jpg", "jpeg", "gif", "webp", "ico", "pdf", "woff", "woff2", "ttf", "otf", "zip", "gz",
];
const FORBIDDEN_NAMES: [&str; 11] = [
    ".env",
    ".dev.vars",
    ".npmrc",
    "credentials.json",
    "id_rsa",
    "id_dsa",
    "id_ecdsa",
    "id_ed25519",
    ".gitleaks.toml",
    ".gitleaksignore",
    ".gitleaksbaseline",
];
const FORBIDDEN_EXTENSIONS: [&str; 4] = [".pem", ".key", ".p12", ".pfx"];
/// Split so this file passes its own scan.
const GITLEAKS_ALLOW: &str = concat!("gitleaks", ":allow");

/// Shown for a file whose own path is on the denylist.
pub const REDACTED_PATH: &str = "<path redacted>";

/// Where a value was found, never the value itself. Line 0 is the file or its
/// path. When the path is on the denylist, `file` is `REDACTED_PATH`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Finding {
    pub file: String,
    pub line: usize,
    pub layer: String,
    /// The rule that found a secret.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
}

/// Which layers run.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Layers {
    #[default]
    All,
    /// For files that stay private: secrets, but no personal data.
    Secrets,
}

pub struct Scanner {
    denylist: Option<Denylist>,
    shapes: Shapes,
    secrets: Secrets,
    layers: Layers,
    ignored: GlobSet,
    config: Config,
}

impl Scanner {
    pub fn new(config: Config, denylist: Option<Denylist>, layers: Layers) -> Result<Self, String> {
        let denylist = denylist.map(|mut list| {
            list.allow_names(&config.allow.names);
            list
        });
        Ok(Self {
            denylist,
            shapes: Shapes::new(&config)?,
            secrets: Secrets::new(&config.secrets.ignore_rules, &config.secrets.ignore_values)?,
            layers,
            ignored: config.ignored()?,
            config,
        })
    }

    pub fn shapes(&self) -> &Shapes {
        &self.shapes
    }

    /// Scans `files`, given relative to `root` with `/` separators.
    pub fn scan(&self, root: &Path, files: &[String]) -> Result<Vec<Finding>, String> {
        let per_file: Vec<Vec<Finding>> = files
            .par_iter()
            .map(|file| match self.layers {
                Layers::All => self.scan_file(root, file),
                Layers::Secrets => self.scan_for_secrets(root, file),
            })
            .collect::<Result<_, _>>()?;
        let mut findings: Vec<Finding> = per_file.into_iter().flatten().collect();
        findings.sort();
        Ok(findings)
    }

    fn is_denied(&self, text: &str) -> bool {
        self.denylist
            .as_ref()
            .is_some_and(|list| list.matches(text))
    }

    fn scan_file(&self, root: &Path, file: &str) -> Result<Vec<Finding>, String> {
        let full = root.join(file);
        let is_denied_path = self.is_denied(file);
        let shown = if is_denied_path { REDACTED_PATH } else { file };
        let failed = |error: std::io::Error| format!("{shown} could not be read: {error}");
        let mut findings = Vec::new();
        let mut add = |layer: &str, line: usize| {
            findings.push(Finding {
                file: shown.to_owned(),
                line,
                layer: layer.to_owned(),
                rule: None,
            });
        };
        if is_denied_path {
            add("denylist", 0);
        }
        let kind = fs::symlink_metadata(&full).map_err(failed)?.file_type();
        if kind.is_symlink() || is_forbidden(file) {
            add("file", 0);
            return Ok(findings);
        }
        if !kind.is_file() {
            return Err(format!("{shown} is not a regular file."));
        }
        let content = fs::read(&full).map_err(failed)?;
        if is_binary(file, &content) {
            if !self.is_approved(file, &content) {
                add("file", 0);
            }
            return Ok(findings);
        }
        let is_ignored = self.ignored.is_match(file);
        for (index, text) in String::from_utf8_lossy(&content).split('\n').enumerate() {
            let line = index + 1;
            if self.is_denied(text) {
                add("denylist", line);
            }
            if text.contains(GITLEAKS_ALLOW) {
                add("file", line);
            }
            let layers = self.shapes.layers(text, is_ignored);
            for layer in layers.map_err(|error| format!("{shown}:{line}: {error}"))? {
                add(layer, line);
            }
        }
        findings.extend(self.secrets_in(file, shown, &content)?);
        Ok(findings)
    }

    fn scan_for_secrets(&self, root: &Path, file: &str) -> Result<Vec<Finding>, String> {
        let full = root.join(file);
        let failed = |error: std::io::Error| format!("{file} could not be read: {error}");
        if fs::symlink_metadata(&full).map_err(failed)?.is_symlink() {
            return Ok(Vec::new());
        }
        let content = fs::read(&full).map_err(failed)?;
        if is_binary(file, &content) {
            return Ok(Vec::new());
        }
        self.secrets_in(file, file, &content)
    }

    fn secrets_in(&self, file: &str, shown: &str, content: &[u8]) -> Result<Vec<Finding>, String> {
        let found = self.secrets.find(file, content)?;
        Ok(found
            .into_iter()
            .map(|(line, rule)| Finding {
                file: shown.to_owned(),
                line,
                layer: "secret".to_owned(),
                rule: Some(rule),
            })
            .collect())
    }

    fn is_approved(&self, file: &str, content: &[u8]) -> bool {
        let digest: String = Sha256::digest(content)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        self.config.binaries.get(file) == Some(&digest)
    }
}

fn is_forbidden(file: &str) -> bool {
    let name = file.rsplit('/').next().unwrap_or(file).to_lowercase();
    FORBIDDEN_NAMES.contains(&name.as_str())
        || (name.starts_with(".env.") && name != ".env.example")
        || FORBIDDEN_EXTENSIONS
            .iter()
            .any(|extension| name.ends_with(extension))
}

fn is_binary(file: &str, content: &[u8]) -> bool {
    let extension = file.rsplit_once('.').map_or("", |(_, extension)| extension);
    BINARY_EXTENSIONS.contains(&extension.to_lowercase().as_str())
        || content[..content.len().min(BINARY_SNIFF_BYTES)].contains(&0)
}

/// Every file under `root` but those in a `.git` directory, symlinks included
/// and not followed.
pub fn walk(root: &Path) -> Result<Vec<String>, String> {
    let mut files = Vec::new();
    let mut directories = vec![PathBuf::new()];
    while let Some(directory) = directories.pop() {
        let failed =
            |error: std::io::Error| format!("{} could not be listed: {error}", directory.display());
        for entry in fs::read_dir(root.join(&directory)).map_err(failed)? {
            let entry = entry.map_err(failed)?;
            let path = directory.join(entry.file_name());
            if entry.file_type().map_err(failed)?.is_dir() {
                if entry.file_name() != ".git" {
                    directories.push(path);
                }
                continue;
            }
            let text = path
                .to_str()
                .ok_or_else(|| format!("{} is not valid UTF-8.", path.display()))?;
            files.push(text.replace(std::path::MAIN_SEPARATOR, "/"));
        }
    }
    Ok(files)
}
