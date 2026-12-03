#![no_std]
#![no_main]
#[allow(warnings)]
mod vmlinux;

use aya_ebpf::{
    helpers::bpf_probe_read_kernel,
    macros::{lsm, map},
    maps::{HashMap, PerCpuArray},
    programs::LsmContext,
};
use aya_log_ebpf::info;

use crate::vmlinux::{file, inode};

#[map]
static PROTECTED: HashMap<u64, u8> = HashMap::with_max_entries(1024, 0);

#[map]
static READ_ERRORS: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);

const MAX_ERRNO: i32 = 4095;

#[lsm(hook = "file_open")]
pub fn file_open(ctx: LsmContext) -> i32 {
    match try_file_open(&ctx) {
        Ok(verdict) => verdict,
        // Fail open. If the inode can't be read we allow the open and count it.
        // Failing closed here could deny files system wide and lock out the box.
        Err(_) => {
            if let Some(count) = READ_ERRORS.get_ptr_mut(0) {
                unsafe { *count += 1 };
            }
            0
        }
    }
}

fn try_file_open(ctx: &LsmContext) -> Result<i32, i32> {
    // Last argument is the verdict of the previous BPF LSM program on this hook.
    // If it already denied the open, keep that denial. The bounds check lets the
    // verifier prove we only ever return a value in [-4095, 0].
    let prev: i32 = ctx.arg(1);
    if prev != 0 {
        return Ok(if (-MAX_ERRNO..0).contains(&prev) {
            prev
        } else {
            -1
        });
    }

    let f: *const file = ctx.arg(0);
    let inode_ptr: *mut inode = unsafe { bpf_probe_read_kernel(&raw const (*f).f_inode)? };
    let i_ino: u64 = unsafe { bpf_probe_read_kernel(&raw const (*inode_ptr).i_ino)? };

    if unsafe { PROTECTED.get(&i_ino) }.is_some() {
        info!(ctx, "protected inode {} opened", i_ino);
    }

    Ok(0)
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
