//! keyguard userspace, loads the guard, fills its maps from the policy and prints every decision.

mod btf;
mod policy;

use std::{
    collections::{HashMap as StdMap, HashSet},
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result};
use aya::{
    EbpfLoader,
    maps::{Array, HashMap, MapData, PerCpuArray, RingBuf},
    programs::Lsm,
};
use clap::{Parser, Subcommand};
use keyguard_common::*;
use log::{debug, warn};
use tokio::{io::unix::AsyncFd, signal, time};

use crate::{
    btf::{Btf, Offsets},
    policy::{Mode, Policy, Stamp, changeable_by_non_root, file_id, general_tool, stamp},
};

/// Guard key files so only the programs you name can open them.
#[derive(Parser)]
#[command(version)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Load the guard and print every decision until Ctrl-C
    Run {
        /// Policy file
        #[arg(long, short, default_value = "/etc/keyguard/keyguard.toml")]
        config: PathBuf,
        /// Override the mode set in the policy file
        #[arg(long, value_enum)]
        mode: Option<Mode>,
        /// Print events as JSON lines
        #[arg(long)]
        json: bool,
        /// Seconds between checks for replaced key files and binaries
        #[arg(long, default_value_t = 5)]
        rescan: u64,
        /// Accept a policy file a normal user can edit, for testing only
        #[arg(long)]
        unsafe_policy: bool,
    },
    /// Validate a policy and show what it resolves to, without loading anything
    Check {
        #[arg(long, short, default_value = "/etc/keyguard/keyguard.toml")]
        config: PathBuf,
    },
}

/// The policy turned into map contents for the files on disk right now.
#[derive(Default, PartialEq)]
struct Resolved {
    keys: StdMap<FileId, KeyInfo>,
    allow: HashSet<AllowKey>,
    /// Every allowed program and parent path with the file and change time we trusted.
    programs: StdMap<PathBuf, Stamp>,
}

impl Resolved {
    /// Allowed programs whose file on disk is no longer the one we trusted.
    fn changed_programs(&self, now: &Resolved) -> Vec<PathBuf> {
        let mut changed: Vec<PathBuf> = self
            .programs
            .iter()
            .filter(|(path, st)| now.programs.get(*path) != Some(*st))
            .map(|(path, _)| path.clone())
            .collect();
        changed.sort();
        changed
    }
}

/// Resolve every path in the policy, returning problems separately so they print once.
fn resolve(policy: &Policy) -> (Resolved, Vec<String>) {
    let mut r = Resolved::default();
    let mut problems = Vec::new();
    for (i, spec) in policy.keys.iter().enumerate() {
        let index = i as u32;
        let flags = if spec.parents.is_empty() {
            0
        } else {
            KEY_REQUIRE_PARENT
        };
        match file_id(&spec.path) {
            Ok(id) => {
                r.keys.insert(id, KeyInfo { index, flags });
            }
            Err(e) => problems.push(format!("key {} not guarded, {e:#}", spec.path.display())),
        }
        for (kind, list) in [(ALLOW_EXE, &spec.allow), (ALLOW_PARENT, &spec.parents)] {
            for p in list {
                match stamp(p) {
                    Ok(st) => {
                        r.allow.insert(AllowKey {
                            key_index: index,
                            kind,
                            file: st.id,
                        });
                        r.programs.insert(p.clone(), st);
                    }
                    Err(e) => {
                        problems.push(format!("allowed program {} skipped, {e:#}", p.display()))
                    }
                }
            }
        }
    }
    (r, problems)
}

struct Maps {
    protected: HashMap<MapData, FileId, KeyInfo>,
    allow: HashMap<MapData, AllowKey, u8>,
    guarded: HashMap<MapData, u32, u32>,
    read_errors: PerCpuArray<MapData, u64>,
}

impl Maps {
    /// Bring both kernel maps in line with what is on disk now, used at start and on reload.
    fn apply(&mut self, old: &Resolved, new: &Resolved) -> Result<()> {
        self.apply_keys(old, new)?;
        for k in old.allow.difference(&new.allow) {
            let _ = self.allow.remove(k);
        }
        for k in new.allow.difference(&old.allow) {
            self.allow.insert(k, 1, 0)?;
        }
        Ok(())
    }

    /// Follow replaced key files without touching the allowlist.
    fn apply_keys(&mut self, old: &Resolved, new: &Resolved) -> Result<()> {
        for id in old.keys.keys().filter(|k| !new.keys.contains_key(*k)) {
            let _ = self.protected.remove(id);
        }
        for (id, info) in &new.keys {
            self.protected.insert(id, info, 0)?;
        }
        Ok(())
    }

    /// Stop trusting a program file, every allow rule that points at it is removed.
    fn revoke(&mut self, current: &mut Resolved, file: FileId) {
        let gone: Vec<AllowKey> = current
            .allow
            .iter()
            .filter(|a| a.file == file)
            .copied()
            .collect();
        for a in gone {
            let _ = self.allow.remove(&a);
            current.allow.remove(&a);
        }
    }

    /// Guard signers that were already running before keyguard started.
    fn seed_guarded(&mut self, r: &Resolved) {
        let Ok(dir) = std::fs::read_dir("/proc") else {
            return;
        };
        for entry in dir.flatten() {
            let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
                continue;
            };
            let Ok(exe) = file_id(&entry.path().join("exe")) else {
                continue;
            };
            for a in r
                .allow
                .iter()
                .filter(|a| a.kind == ALLOW_EXE && a.file == exe)
            {
                let _ = self.guarded.insert(pid, a.key_index, 0);
            }
        }
    }

    /// Forget exited processes so a reused pid does not inherit their protection.
    fn prune_guarded(&mut self) {
        let dead: Vec<u32> = self
            .guarded
            .keys()
            .flatten()
            .filter(|pid| !Path::new(&format!("/proc/{pid}")).exists())
            .collect();
        for pid in dead {
            let _ = self.guarded.remove(&pid);
        }
    }

    fn read_errors(&self) -> u64 {
        self.read_errors
            .get(&0, 0)
            .map(|v| v.iter().sum())
            .unwrap_or(0)
    }
}

fn take<T>(ebpf: &mut aya::Ebpf, name: &str) -> Result<T>
where
    T: TryFrom<aya::maps::Map, Error = aya::maps::MapError>,
{
    let map = ebpf
        .take_map(name)
        .with_context(|| format!("map {name} missing"))?;
    Ok(T::try_from(map)?)
}

fn attach(ebpf: &mut aya::Ebpf, btf: &aya::Btf, prog: &str, hook: &str) -> Result<()> {
    let p: &mut Lsm = ebpf
        .program_mut(prog)
        .with_context(|| format!("program {prog} missing"))?
        .try_into()?;
    p.load(hook, btf)
        .with_context(|| format!("loading {prog}"))?;
    p.attach().with_context(|| format!("attaching {prog}"))?;
    Ok(())
}

fn check_bpf_lsm() -> Result<()> {
    let lsms = std::fs::read_to_string("/sys/kernel/security/lsm").unwrap_or_default();
    if !lsms.split(',').any(|l| l.trim() == "bpf") {
        anyhow::bail!(
            "BPF LSM is not active, /sys/kernel/security/lsm is \"{}\". Add bpf to the lsm= kernel parameter and reboot.",
            lsms.trim()
        );
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("warn")).init();
    match Cli::parse().cmd {
        Cmd::Check { config } => check(&config),
        Cmd::Run {
            config,
            mode,
            json,
            rescan,
            unsafe_policy,
        } => run(&config, mode, json, rescan, unsafe_policy).await,
    }
}

fn check(config: &Path) -> Result<()> {
    let policy = Policy::load(config)?;
    match changeable_by_non_root(config) {
        Some(why) => println!("policy file: NOT SAFE, {why}"),
        None => println!("policy file: ok"),
    }
    println!(
        "mode: {}",
        if policy.mode == Mode::Enforce {
            "enforce"
        } else {
            "audit"
        }
    );
    for (i, k) in policy.keys.iter().enumerate() {
        let id = file_id(&k.path).map(|f| format!("dev {} inode {}", f.dev, f.ino));
        println!(
            "key {i}: {} ({})",
            k.path.display(),
            id.unwrap_or_else(|e| format!("{e:#}"))
        );
        for (label, list) in [("allow ", &k.allow), ("parent", &k.parents)] {
            for p in list {
                let state = match file_id(p) {
                    Err(e) => format!("{e:#}"),
                    Ok(_) => {
                        program_warning(p).map_or("ok".to_string(), |w| format!("WARNING {w}"))
                    }
                };
                println!("  {label} {} ({state})", p.display());
            }
        }
    }
    let btf = Btf::from_sys_fs()?;
    for (name, off) in Offsets::read(&btf)?.0 {
        debug!("{name} = {off}");
    }
    println!("kernel BTF: all field offsets found");
    match check_bpf_lsm() {
        Ok(()) => println!("BPF LSM: active"),
        Err(e) => println!("BPF LSM: {e:#}"),
    }
    Ok(())
}

async fn run(
    config: &Path,
    mode_override: Option<Mode>,
    json: bool,
    rescan: u64,
    unsafe_policy: bool,
) -> Result<()> {
    let mut policy = Policy::load_safe(config, unsafe_policy)?;
    let mut policy_stamp = stamp(config).ok();
    warn_programs(&policy);
    let mode = mode_override.unwrap_or(policy.mode);
    check_bpf_lsm()?;

    // Field offsets and hook shapes for this kernel.
    let kbtf = Btf::from_sys_fs()?;
    let offsets = Offsets::read(&kbtf)?;
    let bpf_args = kbtf.func_arg_count("bpf_lsm_bpf").ok();

    // Older kernels count BPF maps against the memlock limit, so lift it.
    let rlim = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };
    if unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &rlim) } != 0 {
        debug!("remove limit on locked memory failed");
    }

    let mut loader = EbpfLoader::new();
    for (name, value) in &offsets.0 {
        loader.override_global(name, value, true);
    }
    let mut ebpf = loader
        .load(aya::include_bytes_aligned!(concat!(
            env!("OUT_DIR"),
            "/keyguard"
        )))
        .context("loading eBPF object")?;

    let mut maps = Maps {
        protected: take(&mut ebpf, "PROTECTED")?,
        allow: take(&mut ebpf, "ALLOW")?,
        guarded: take(&mut ebpf, "GUARDED")?,
        read_errors: take(&mut ebpf, "READ_ERRORS")?,
    };
    let mut cfg: Array<MapData, u32> = take(&mut ebpf, "CONFIG")?;
    let events: RingBuf<MapData> = take(&mut ebpf, "EVENTS")?;

    let (mut current, problems) = resolve(&policy);
    problems.iter().for_each(|p| warn!("{p}"));
    maps.apply(&Resolved::default(), &current)?;
    maps.seed_guarded(&current);
    let mode_val = if mode == Mode::Enforce {
        MODE_ENFORCE
    } else {
        MODE_AUDIT
    };
    cfg.set(CFG_MODE, mode_val, 0)?;
    cfg.set(CFG_USERSPACE_TGID, std::process::id(), 0)?;

    // Maps are ready, go live, with the bpf hook last so our own loads raise no alerts.
    let btf = aya::Btf::from_sys_fs()?;
    attach(&mut ebpf, &btf, "file_open", "file_open")?;
    attach(
        &mut ebpf,
        &btf,
        "ptrace_access_check",
        "ptrace_access_check",
    )?;
    attach(&mut ebpf, &btf, "kernel_read_file", "kernel_read_file")?;
    attach(&mut ebpf, &btf, "kernel_load_data", "kernel_load_data")?;
    match bpf_args {
        Some(3) => attach(&mut ebpf, &btf, "bpf_v3", "bpf")?,
        Some(4) => attach(&mut ebpf, &btf, "bpf_v4", "bpf")?,
        other => warn!("bpf hook has {other:?} arguments on this kernel, BPF load alerts are off"),
    }

    eprintln!(
        "keyguard running in {} mode, {} key(s), {} allow rule(s). Ctrl-C to stop.",
        if mode == Mode::Enforce {
            "ENFORCE"
        } else {
            "audit"
        },
        current.keys.len(),
        current.allow.len()
    );

    // Safe because the ring buffer keeps its fd open for as long as AsyncFd holds it.
    let mut events =
        unsafe { AsyncFd::register_with_interest(events, tokio::io::Interest::READABLE) }
            .map_err(|e| anyhow::anyhow!("cannot watch the event ring buffer: {e}"))?;
    let mut tick = time::interval(Duration::from_secs(rescan.max(1)));
    let mut names = ExeNames::default();
    names.learn(&current.programs);
    let mut alerts = AlertDedup::default();
    let mut warned: Vec<PathBuf> = Vec::new();
    let mut hangup = signal::unix::signal(signal::unix::SignalKind::hangup())?;
    let ctrl_c = signal::ctrl_c();
    tokio::pin!(ctrl_c);

    loop {
        tokio::select! {
            _ = &mut ctrl_c => break,
            guard = events.readable_mut() => {
                let mut guard = guard?;
                let rb = guard.get_inner_mut();
                while let Some(item) = rb.next() {
                    if item.len() >= std::mem::size_of::<Event>() {
                        let ev: Event = unsafe { std::ptr::read_unaligned(item.as_ptr().cast()) };
                        if alerts.first(&ev) {
                            print_event(&ev, &policy, json, &mut names);
                        }
                    }
                }
                guard.clear_ready();
            }
            _ = hangup.recv() => {
                // Reload re-reads the policy and trusts the programs now on disk.
                let policy_note = match Policy::load_safe(config, unsafe_policy) {
                    Ok(p) => {
                        policy = p;
                        "policy and programs"
                    }
                    Err(e) => {
                        eprintln!("ALERT reload kept the old policy, {e:#}");
                        "programs only, old policy kept"
                    }
                };
                policy_stamp = stamp(config).ok();
                warn_programs(&policy);
                let (fresh, problems) = resolve(&policy);
                problems.iter().for_each(|p| warn!("{p}"));
                maps.apply(&current, &fresh)?;
                current = fresh;
                names.learn(&current.programs);
                warned.clear();
                eprintln!(
                    "reloaded {policy_note}, {} key(s), {} allow rule(s)", current.keys.len(), current.allow.len());
            }
            _ = tick.tick() => {
                let (fresh, problems) = resolve(&policy);
                if fresh.keys != current.keys {
                    eprintln!("key files changed on disk, updating the guard");
                    problems.iter().for_each(|p| warn!("{p}"));
                    maps.apply_keys(&current, &fresh)?;
                    current.keys = fresh.keys.clone();
                }
                // A changed program is never trusted on its own, malware could have swapped it.
                let changed = current.changed_programs(&fresh);
                if changed != warned {
                    for path in &changed {
                        if let Some(old) = current.programs.get(path).copied() {
                            maps.revoke(&mut current, old.id);
                        }
                        eprintln!(
                            "ALERT allowed program {} changed on disk and is no longer trusted. If you upgraded it, run sudo kill -HUP {} to trust the new file.",
                            path.display(),
                            std::process::id()
                        );
                    }
                    names.learn(&fresh.programs);
                    warned = changed;
                }
                // An edited policy only applies on reload, so say so and flag it if it became unsafe.
                let now = stamp(config).ok();
                if now != policy_stamp {
                    eprintln!("policy file changed on disk, run sudo kill -HUP {} to apply it", std::process::id());
                    if let Some(why) = changeable_by_non_root(config) {
                        eprintln!("ALERT policy file is no longer safe, {why}");
                    }
                    policy_stamp = now;
                }
                maps.prune_guarded();
                alerts.flush();
            }
        }
    }

    alerts.flush();
    let errors = maps.read_errors();
    if errors > 0 {
        eprintln!("kernel reads failed {errors} times, those accesses were allowed");
    }
    eprintln!("keyguard stopped, guard removed");
    Ok(())
}

/// Print a warning for every weak allowed program in the policy.
fn warn_programs(policy: &Policy) {
    for k in &policy.keys {
        for p in k.allow.iter().chain(&k.parents) {
            if let Some(w) = program_warning(p) {
                warn!("allowed program {} is weak, {w}", p.display());
            }
        }
    }
}

/// Why an allowed program weakens the guard, if it does.
fn program_warning(path: &Path) -> Option<String> {
    if let Some(tool) = general_tool(path) {
        return Some(format!(
            "{tool} runs or reads whatever it is told, so any script using it can open the key"
        ));
    }
    changeable_by_non_root(path)
        .map(|why| format!("{why}, a normal user could swap it, install it as root"))
}

/// Turns a device and inode back into a program path for the log.
#[derive(Default)]
struct ExeNames {
    cache: StdMap<FileId, String>,
    scanned: bool,
}

impl ExeNames {
    /// Remember the policy's own programs so they always show by path.
    fn learn(&mut self, programs: &StdMap<PathBuf, Stamp>) {
        for (path, st) in programs {
            self.cache.insert(st.id, path.display().to_string());
        }
    }

    fn name(&mut self, ev: &Event) -> String {
        if let Ok(p) = std::fs::read_link(format!("/proc/{}/exe", ev.pid)) {
            return p.display().to_string();
        }
        // Short lived processes are gone by now, so search the usual bin folders once.
        if !self.scanned {
            self.scanned = true;
            for dir in [
                "/usr/bin",
                "/usr/sbin",
                "/usr/local/bin",
                "/usr/local/sbin",
                "/bin",
                "/sbin",
            ] {
                let Ok(entries) = std::fs::read_dir(dir) else {
                    continue;
                };
                for e in entries.flatten() {
                    if let Ok(id) = file_id(&e.path()) {
                        self.cache
                            .entry(id)
                            .or_insert_with(|| e.path().display().to_string());
                    }
                }
            }
        }
        self.cache
            .get(&ev.exe)
            .cloned()
            .unwrap_or_else(|| format!("unknown(dev {} inode {})", ev.exe.dev, ev.exe.ino))
    }
}

/// Prints the first alert per process each rescan and counts the rest, bpftool alone loads thousands.
#[derive(Default)]
struct AlertDedup {
    seen: StdMap<(u32, u32), u64>,
}

impl AlertDedup {
    fn first(&mut self, ev: &Event) -> bool {
        if ev.verdict != VERDICT_ALERT {
            return true;
        }
        let n = self.seen.entry((ev.kind, ev.pid)).or_insert(0);
        *n += 1;
        *n == 1
    }

    fn flush(&mut self) {
        for ((kind, pid), n) in self.seen.drain() {
            if n > 1 {
                let what = if kind == EV_BPF_LOAD {
                    "BPF program loads"
                } else {
                    "module loads"
                };
                eprintln!("pid {pid}: {} more {what} since the first alert", n - 1);
            }
        }
    }
}

fn print_event(ev: &Event, policy: &Policy, json: bool, names: &mut ExeNames) {
    let kind = match ev.kind {
        EV_KEY_OPEN => "key_open",
        EV_MEMORY_READ => "memory_read",
        EV_BPF_LOAD => "bpf_load",
        EV_MODULE_LOAD => "module_load",
        _ => "unknown",
    };
    let verdict = match ev.verdict {
        VERDICT_ALLOW => "allow",
        VERDICT_WOULD_DENY => "would_deny",
        VERDICT_DENY => "deny",
        _ => "alert",
    };
    let comm_len = ev
        .comm
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(ev.comm.len());
    let comm = String::from_utf8_lossy(&ev.comm[..comm_len]);
    let exe = names.name(ev);
    let key = match ev.kind {
        EV_KEY_OPEN | EV_MEMORY_READ => policy
            .keys
            .get(ev.key_index as usize)
            .map(|k| k.path.display().to_string())
            .unwrap_or_default(),
        _ => String::new(),
    };
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    if json {
        let line = serde_json::json!({
            "ts": ts, "event": kind, "verdict": verdict, "key": key,
            "pid": ev.pid, "ppid": ev.ppid, "uid": ev.uid,
            "comm": comm, "exe": exe, "target_pid": ev.target_pid,
        });
        println!("{line}");
    } else {
        let mut line = format!(
            "{ts} {:<10} {kind:<11} pid={} comm={comm} exe={exe} uid={} ppid={}",
            verdict.to_uppercase(),
            ev.pid,
            ev.uid,
            ev.ppid
        );
        if !key.is_empty() {
            line.push_str(&format!(" key={key}"));
        }
        if ev.kind == EV_MEMORY_READ {
            line.push_str(&format!(" target_pid={}", ev.target_pid));
        }
        println!("{line}");
    }
}
