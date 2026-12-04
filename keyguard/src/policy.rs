//! Policy file, which keys to guard and which programs may open them. See examples/keyguard.toml.

use std::{
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail};
use keyguard_common::FileId;
use serde::Deserialize;

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    #[default]
    Audit,
    Enforce,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    #[serde(default)]
    pub mode: Mode,
    #[serde(rename = "key")]
    pub keys: Vec<KeySpec>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeySpec {
    pub path: PathBuf,
    pub allow: Vec<PathBuf>,
    #[serde(default)]
    pub parents: Vec<PathBuf>,
}

impl Policy {
    /// Load a policy only if no normal user could have edited it, unless unsafe_ok is set for testing.
    pub fn load_safe(path: &Path, unsafe_ok: bool) -> Result<Self> {
        if let Some(why) = changeable_by_non_root(path) {
            if !unsafe_ok {
                bail!(
                    "policy {} is not safe, {why}. Make the file and its folders root owned and not writable by others, or pass --unsafe-policy for testing.",
                    path.display()
                );
            }
            log::warn!("using an unsafe policy file for testing, {why}");
        }
        Self::load(path)
    }

    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("cannot read policy {}", path.display()))?;
        let policy: Policy =
            toml::from_str(&text).with_context(|| format!("bad policy {}", path.display()))?;
        if policy.keys.is_empty() {
            bail!("policy {} has no [[key]] entries", path.display());
        }
        for k in &policy.keys {
            if k.allow.is_empty() {
                bail!(
                    "key {} has an empty allow list, nothing could open it",
                    k.path.display()
                );
            }
        }
        Ok(policy)
    }
}

/// Convert stat's device number to the kernel encoding the eBPF program reads.
pub fn kernel_dev(st_dev: u64) -> u64 {
    let major = ((st_dev >> 8) & 0xfff) | (((st_dev >> 32) as u32 & !0xfff) as u64);
    let minor = (st_dev & 0xff) | (((st_dev >> 12) as u32 & !0xff) as u64);
    (major << 20) | minor
}

/// A program file plus when its content or metadata last changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stamp {
    pub id: FileId,
    pub ctime: i64,
    pub ctime_nsec: i64,
}

/// Stamp of a path, so an in place overwrite is caught even when the inode stays the same.
pub fn stamp(path: &Path) -> Result<Stamp> {
    let meta =
        std::fs::metadata(path).with_context(|| format!("cannot stat {}", path.display()))?;
    Ok(Stamp {
        id: FileId {
            dev: kernel_dev(meta.dev()),
            ino: meta.ino(),
        },
        ctime: meta.ctime(),
        ctime_nsec: meta.ctime_nsec(),
    })
}

/// Device and inode of a path, following symlinks to the real file the kernel sees.
pub fn file_id(path: &Path) -> Result<FileId> {
    let meta =
        std::fs::metadata(path).with_context(|| format!("cannot stat {}", path.display()))?;
    Ok(FileId {
        dev: kernel_dev(meta.dev()),
        ino: meta.ino(),
    })
}

/// Why a normal user could change this file, checking the file and every folder above it.
pub fn changeable_by_non_root(path: &Path) -> Option<String> {
    let real = std::fs::canonicalize(path).ok()?;
    for p in real.ancestors() {
        let meta = std::fs::metadata(p).ok()?;
        if meta.uid() != 0 {
            return Some(format!("{} is owned by uid {}", p.display(), meta.uid()));
        }
        // A sticky folder like /tmp only lets each user rename their own files.
        let sticky = meta.is_dir() && meta.mode() & 0o1000 != 0;
        if meta.mode() & 0o022 != 0 && !sticky {
            return Some(format!("{} is writable by group or others", p.display()));
        }
    }
    None
}

/// Programs that run or read whatever they are told, allowing one lets any script reach the key.
const GENERAL_TOOLS: &[&str] = &[
    "sh", "bash", "dash", "zsh", "fish", "ksh", "busybox", "env", "sudo", "su", "doas", "python",
    "perl", "ruby", "node", "nodejs", "bun", "deno", "php", "lua", "java", "cat", "cp", "dd",
    "tar", "less", "more", "head", "tail", "grep", "sed", "awk", "gawk", "base64", "xxd", "od",
    "strings", "scp", "rsync", "curl", "wget", "nc", "socat",
];

/// The general tool a path points to, if it is one.
pub fn general_tool(path: &Path) -> Option<&'static str> {
    let real = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let name = real.file_name()?.to_string_lossy().to_string();
    // python3.12 and lua5.4 count as python and lua.
    let base = name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    GENERAL_TOOLS.iter().copied().find(|t| *t == base)
}
