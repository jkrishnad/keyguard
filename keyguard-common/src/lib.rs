#![no_std]

//! Types shared by the kernel program and userspace, repr C so both sides agree on the layout.

/// A file as the kernel sees it, dev uses the kernel encoding of major and minor.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FileId {
    pub dev: u64,
    pub ino: u64,
}

/// Value stored for every protected key file.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyInfo {
    /// Position of the key in the policy file.
    pub index: u32,
    /// Set KEY_REQUIRE_PARENT to also check the parent program.
    pub flags: u32,
}

/// The opening program's parent must also be on the key's parents list.
pub const KEY_REQUIRE_PARENT: u32 = 1;

/// One allowlist entry, kind is ALLOW_EXE or ALLOW_PARENT.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AllowKey {
    pub key_index: u32,
    pub kind: u32,
    pub file: FileId,
}

pub const ALLOW_EXE: u32 = 0;
pub const ALLOW_PARENT: u32 = 1;

/// Slots in the CONFIG array.
pub const CFG_MODE: u32 = 0;
pub const CFG_USERSPACE_TGID: u32 = 1;
pub const CFG_LEN: u32 = 2;

pub const MODE_AUDIT: u32 = 0;
pub const MODE_ENFORCE: u32 = 1;

pub const EV_KEY_OPEN: u32 = 1;
pub const EV_MEMORY_READ: u32 = 2;
pub const EV_BPF_LOAD: u32 = 3;
pub const EV_MODULE_LOAD: u32 = 4;

pub const VERDICT_ALLOW: u32 = 0;
/// Audit mode, this access would be denied in enforce mode.
pub const VERDICT_WOULD_DENY: u32 = 1;
pub const VERDICT_DENY: u32 = 2;
/// Alert only, keyguard never blocks this kind.
pub const VERDICT_ALERT: u32 = 3;

/// One decision, sent from the kernel to userspace.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Event {
    pub kind: u32,
    pub verdict: u32,
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub key_index: u32,
    /// Process whose memory was asked for, memory reads only.
    pub target_pid: u32,
    pub _pad: u32,
    pub exe: FileId,
    pub comm: [u8; 16],
}

#[cfg(feature = "user")]
mod pod {
    use super::*;
    unsafe impl aya::Pod for FileId {}
    unsafe impl aya::Pod for KeyInfo {}
    unsafe impl aya::Pod for AllowKey {}
    unsafe impl aya::Pod for Event {}
}
