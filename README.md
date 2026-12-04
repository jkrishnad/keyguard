# keyguard

**The problem.** You install a package. Its install script runs as you, opens your ssh key, your
cloud credentials and your wallet, and sends them out. File permissions don't stop it, because
Linux only checks **which user** opens a file, and the script is you. IronWorm and ChainDrop
stole keys exactly this way in 2026.

**The fix.** keyguard also checks **which program** opens the file, inside the kernel. You list
your secret files and the programs allowed to use them. Your ssh key opens for ssh, your API
token for your service, your wallet for its signer. Anything else gets `Operation not permitted`,
even when it runs as you.

![How keyguard works](docs/how-it-works.svg)

## What it does

- **Blocks other programs from opening a protected file**, hard links and root included.
- **Blocks reading the memory or environment** of a program that holds a protected file.
- **Stops trusting an allowed program if it changes on disk**, until you approve the new version.
- **Refuses a policy file a normal user could edit**, and warns about weak rules such as allowing
  `bash` or `python`.
- **Alerts on new BPF programs and kernel modules**, the usual first step in switching it off.
- **Logs every decision**, as text or JSON.

## Usage

```shell
make build                            # build the binary
make check                            # validate /etc/keyguard/keyguard.toml
make run                              # start guarding
make audit                            # start guarding, log only
sudo kill -HUP $(pgrep -x keyguard)   # reload after you upgrade an allowed program
```

Pass `CONFIG=path` to use another policy file. The Makefile runs everything inside a
[Lima](https://lima-vm.io) VM named `ebpf-dev` from a Mac terminal. On a Linux machine run the
same commands directly, for example `cargo build --release` and
`sudo target/release/keyguard run -c /etc/keyguard/keyguard.toml`.

The policy lists each file and the programs allowed to open it. See
[examples/keyguard.toml](examples/keyguard.toml) for more.

```toml
mode = "audit"   # audit only logs, enforce blocks

[[key]]
path  = "/home/deploy/.ssh/id_ed25519"
allow = ["/usr/bin/ssh", "/usr/bin/ssh-agent"]

[[key]]
path    = "/etc/myapp/api-token"
allow   = ["/usr/local/bin/myapp"]
parents = ["/usr/lib/systemd/systemd"]   # only when systemd started it
```

Keep the policy root owned, for example `/etc/keyguard/keyguard.toml` with mode 644. Start in
audit mode, read the log for a day, then switch to enforce.

## Requirements

- Linux 5.10 or newer with BPF LSM turned on. Check with `cat /sys/kernel/security/lsm`, it must
  list `bpf`. If not, add `bpf` to the `lsm=` kernel parameter and reboot.
- Root to run it. Building needs Rust nightly and `bpf-linker`.

## Limits

- **Root can still remove it.** keyguard alerts on the BPF and module loads that would usually
  come first, but whoever controls the kernel wins.
- **An allowed program can still be used.** If you allow a CLI that signs or sends with a key,
  malware can run that CLI instead of stealing the key. Allow long running services and use
  `parents`.
- **Code injected into an allowed program** with tricks like `LD_PRELOAD` runs as that program.
  The `parents` rule blocks most of this, a full fix is planned.
- **Changes are caught every 5 seconds**, so a replaced file or program has a short window.
  `--rescan` sets the interval.
- **Guarded programs show less detail** in tools like `ps`, because those reads go through the
  same memory check.
- **btrfs subvolumes and some overlay setups** are not supported yet.

## License

MIT or Apache 2.0. The kernel side is GPL 2.0 or MIT, which the kernel requires for BPF programs.
