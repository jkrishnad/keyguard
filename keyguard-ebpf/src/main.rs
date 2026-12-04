#![no_std]
#![no_main]

//! keyguard kernel side, BPF LSM programs that guard key files.
//! Struct field offsets are filled in by userspace at start so one binary runs on many kernels.

use aya_ebpf::{
    helpers::{
        bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_get_current_task,
        bpf_get_current_uid_gid, bpf_probe_read_kernel,
    },
    macros::{lsm, map},
    maps::{Array, HashMap, LruHashMap, PerCpuArray, RingBuf},
    programs::LsmContext,
};
use keyguard_common::*;

// Field offsets, written by userspace from the running kernel's BTF.
#[unsafe(no_mangle)]
static OFF_FILE_INODE: u64 = 0;
#[unsafe(no_mangle)]
static OFF_INODE_INO: u64 = 0;
#[unsafe(no_mangle)]
static OFF_INODE_SB: u64 = 0;
#[unsafe(no_mangle)]
static OFF_SB_DEV: u64 = 0;
#[unsafe(no_mangle)]
static OFF_TASK_MM: u64 = 0;
#[unsafe(no_mangle)]
static OFF_TASK_PARENT: u64 = 0;
#[unsafe(no_mangle)]
static OFF_TASK_TGID: u64 = 0;
#[unsafe(no_mangle)]
static OFF_MM_EXE: u64 = 0;

/// Protected key files and the policy entry each one belongs to.
#[map]
static PROTECTED: HashMap<FileId, KeyInfo> = HashMap::with_max_entries(1024, 0);

/// Programs and parents allowed to open each key.
#[map]
static ALLOW: HashMap<AllowKey, u8> = HashMap::with_max_entries(4096, 0);

/// Processes that opened a key, so their memory is guarded too.
#[map]
static GUARDED: LruHashMap<u32, u32> = LruHashMap::with_max_entries(4096, 0);

/// Mode and the userspace program's own process id.
#[map]
static CONFIG: Array<u32> = Array::with_max_entries(CFG_LEN, 0);

/// Every decision goes to userspace through here.
#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

/// How many times a kernel read failed and we allowed the access.
#[map]
static READ_ERRORS: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);

const EPERM: i32 = 1;
const MAX_ERRNO: i32 = 4095;
const BPF_PROG_LOAD: i32 = 5;
const LOADING_MODULE: u32 = 2;
const NO_FILE: FileId = FileId { dev: 0, ino: 0 };

// Kernel memory readers

#[inline(always)]
fn off(v: &u64) -> usize {
    // read_volatile stops the compiler from folding in the 0 placeholder.
    unsafe { core::ptr::read_volatile(v) as usize }
}

#[inline(always)]
fn rd<T>(base: *const u8, offset: usize) -> Result<T, i32> {
    unsafe { bpf_probe_read_kernel(base.wrapping_add(offset) as *const T) }
}

#[inline(always)]
fn file_id(file: *const u8) -> Result<FileId, i32> {
    let inode: *const u8 = rd(file, off(&OFF_FILE_INODE))?;
    if inode.is_null() {
        return Err(-1);
    }
    let ino: u64 = rd(inode, off(&OFF_INODE_INO))?;
    let sb: *const u8 = rd(inode, off(&OFF_INODE_SB))?;
    let dev: u32 = rd(sb, off(&OFF_SB_DEV))?;
    Ok(FileId {
        dev: dev as u64,
        ino,
    })
}

/// The program a task runs, None for kernel threads.
#[inline(always)]
fn task_exe(task: *const u8) -> Result<Option<FileId>, i32> {
    let mm: *const u8 = rd(task, off(&OFF_TASK_MM))?;
    if mm.is_null() {
        return Ok(None);
    }
    let exe: *const u8 = rd(mm, off(&OFF_MM_EXE))?;
    if exe.is_null() {
        return Ok(None);
    }
    Ok(Some(file_id(exe)?))
}

#[inline(always)]
fn task_tgid(task: *const u8) -> Result<u32, i32> {
    rd::<i32>(task, off(&OFF_TASK_TGID)).map(|t| t as u32)
}

#[inline(always)]
fn task_parent(task: *const u8) -> Result<*const u8, i32> {
    rd(task, off(&OFF_TASK_PARENT))
}

#[inline(always)]
fn current_task() -> *const u8 {
    unsafe { bpf_get_current_task() as *const u8 }
}

#[inline(always)]
fn current_tgid() -> u32 {
    (bpf_get_current_pid_tgid() >> 32) as u32
}

// Decisions

#[inline(always)]
fn config(index: u32) -> u32 {
    CONFIG.get(index).copied().unwrap_or(0)
}

#[inline(always)]
fn decide(allowed: bool) -> u32 {
    if allowed {
        VERDICT_ALLOW
    } else if config(CFG_MODE) == MODE_ENFORCE {
        VERDICT_DENY
    } else {
        VERDICT_WOULD_DENY
    }
}

#[inline(always)]
fn verdict_ret(verdict: u32) -> i32 {
    if verdict == VERDICT_DENY { -EPERM } else { 0 }
}

/// Pass on the earlier program's verdict, kept in the range the verifier accepts.
#[inline(always)]
fn pass_on(prev: i32) -> i32 {
    if (-MAX_ERRNO..=0).contains(&prev) {
        prev
    } else {
        -EPERM
    }
}

#[inline(always)]
fn count_error() {
    if let Some(count) = READ_ERRORS.get_ptr_mut(0) {
        unsafe { *count += 1 };
    }
}

#[inline(always)]
fn is_allowed(key_index: u32, kind: u32, file: FileId) -> bool {
    let key = AllowKey {
        key_index,
        kind,
        file,
    };
    unsafe { ALLOW.get(&key) }.is_some()
}

#[inline(always)]
fn emit(kind: u32, verdict: u32, key_index: u32, target_pid: u32, exe: FileId) {
    let ppid = task_parent(current_task()).and_then(task_tgid).unwrap_or(0);
    let event = Event {
        kind,
        verdict,
        pid: current_tgid(),
        ppid,
        uid: bpf_get_current_uid_gid() as u32,
        key_index,
        target_pid,
        _pad: 0,
        exe,
        comm: bpf_get_current_comm().unwrap_or([0; 16]),
    };
    let _ = EVENTS.output::<Event>(&event, 0);
}

#[inline(always)]
fn current_exe() -> FileId {
    task_exe(current_task()).ok().flatten().unwrap_or(NO_FILE)
}

// Hook 1, opening a key file

#[lsm(hook = "file_open")]
pub fn file_open(ctx: LsmContext) -> i32 {
    let prev: i32 = ctx.arg(1);
    if prev != 0 {
        return pass_on(prev);
    }
    // Fail open on read errors, failing closed could deny every file and lock out the box.
    try_file_open(&ctx).unwrap_or_else(|_| {
        count_error();
        0
    })
}

fn try_file_open(ctx: &LsmContext) -> Result<i32, i32> {
    let file: *const u8 = ctx.arg(0);
    let Some(info) = (unsafe { PROTECTED.get(&file_id(file)?) }).copied() else {
        return Ok(0);
    };

    let task = current_task();
    // Kernel threads have no program and are not who we guard against.
    let Some(exe) = task_exe(task)? else {
        return Ok(0);
    };

    let mut allowed = is_allowed(info.index, ALLOW_EXE, exe);
    if allowed && info.flags & KEY_REQUIRE_PARENT != 0 {
        allowed = match task_exe(task_parent(task)?)? {
            Some(parent) => is_allowed(info.index, ALLOW_PARENT, parent),
            None => false,
        };
    }

    if allowed {
        // This process now holds the key, so its memory is guarded from here on.
        let _ = GUARDED.insert(&current_tgid(), &info.index, 0);
    }
    let verdict = decide(allowed);
    emit(EV_KEY_OPEN, verdict, info.index, 0, exe);
    Ok(verdict_ret(verdict))
}

// Hook 2, reading a guarded process's memory, environ, ptrace or process_vm_readv

#[lsm(hook = "ptrace_access_check")]
pub fn ptrace_access_check(ctx: LsmContext) -> i32 {
    let prev: i32 = ctx.arg(2);
    if prev != 0 {
        return pass_on(prev);
    }
    try_ptrace(&ctx).unwrap_or_else(|_| {
        count_error();
        0
    })
}

fn try_ptrace(ctx: &LsmContext) -> Result<i32, i32> {
    let child: *const u8 = ctx.arg(0);
    let child_tgid = task_tgid(child)?;
    let Some(key_index) = (unsafe { GUARDED.get(&child_tgid) }).copied() else {
        return Ok(0);
    };
    let me = current_tgid();
    if me == child_tgid || me == config(CFG_USERSPACE_TGID) {
        return Ok(0);
    }
    let verdict = decide(false);
    emit(
        EV_MEMORY_READ,
        verdict,
        key_index,
        child_tgid,
        current_exe(),
    );
    Ok(verdict_ret(verdict))
}

// Hook 3, new BPF programs, alert only
// Newer kernels pass one more argument to this hook, so userspace loads the matching copy.

#[lsm(hook = "bpf")]
pub fn bpf_v3(ctx: LsmContext) -> i32 {
    bpf_alert(&ctx, ctx.arg(3))
}

#[lsm(hook = "bpf")]
pub fn bpf_v4(ctx: LsmContext) -> i32 {
    bpf_alert(&ctx, ctx.arg(4))
}

#[inline(always)]
fn bpf_alert(ctx: &LsmContext, prev: i32) -> i32 {
    let cmd: i32 = ctx.arg(0);
    if cmd == BPF_PROG_LOAD && current_tgid() != config(CFG_USERSPACE_TGID) {
        emit(EV_BPF_LOAD, VERDICT_ALERT, 0, 0, current_exe());
    }
    pass_on(prev)
}

// Hook 4, kernel modules, alert only

#[lsm(hook = "kernel_read_file")]
pub fn kernel_read_file(ctx: LsmContext) -> i32 {
    module_alert(ctx.arg(1), ctx.arg(3))
}

#[lsm(hook = "kernel_load_data")]
pub fn kernel_load_data(ctx: LsmContext) -> i32 {
    module_alert(ctx.arg(0), ctx.arg(2))
}

#[inline(always)]
fn module_alert(id: u32, prev: i32) -> i32 {
    if id == LOADING_MODULE {
        emit(EV_MODULE_LOAD, VERDICT_ALERT, 0, 0, current_exe());
    }
    pass_on(prev)
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
