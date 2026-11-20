# amni-tesseract

> **EXPERIMENTAL: shadow mode only, audit-only, does not block.**
>
> This is Phase 1. It records a signed baseline, rechecks it, scores events
> on four axes, and flags odd connections. It does not deny execs or
> connects, freeze cgroups, change sysctl, sudo, polkit, lockdown, or
> package signing, or install itself. A clean run is not a security
> boundary. Do not run this as enforcement, and do not treat it as
> production hardening.

Shadow-mode integrity and audit for a Linux machine.

It keeps a signed baseline of kernel identity, boot files, selected
binaries, and config. It rechecks that baseline, scores sensitive actions
on four axes (who, what, how, when), and notes odd per-process
connections. Phase 1 only logs.

This repository is the public, standalone copy of that Phase 1 angel. It
is labeled experimental shadow mode. Helium holds the rules, the snapshot,
the signature, and the watcher. C is only the observe-only BPF program and
its loader. The loader attaches `sched_process_exec` and `sys_enter_connect`,
returns 0 from both, and refuses any `lsm/` section.

Layout matches the original angel path (`angels/amni-tesseract/`, plus
`docs/amni-tesseract.md`) so the build and test commands stay the same.
This tree does not depend on `amni-watch` or `wrule.gold`. It imports only
Helium's standard library (`std`, `os`, `ffi`, `json`, `crypto.hash`,
`crypto.c25519`, `crypto.rand`) and the `tess_*` modules in this
repository.

## Threat model

Passwords and the TPM are assumed compromised. Phase 1 does not ask for
either. Trust is an Ed25519 signature over a canonical baseline of file
identity and SHA-256, checked before each recheck is believed. The signing
seed is not stored in atex, because an atex knowledge base is readable by
the assistant that uses it. The public key travels with the envelope.

The four-axis model is:

1. **Who.** The caller, and the program it came from, must be a known OS
   or toolchain identity. An unknown, untrusted, or crossed lineage fails.
2. **What.** An unknown, untrusted, browser, or mail role does not read a
   secret path. Only the OS role reads or writes the trusted computing
   base. Only the OS role and the toolchain write persistence paths.
3. **How.** No `memfd`, writable-exec, unprivileged user namespace, or raw
   socket. `ptrace` of a secret is a violation. `io_uring` from anything
   but the OS role is a violation.
4. **When.** Twenty or more failures in the caller's window, eight or more
   connections, or the full chain download → chmod → exec → secret read →
   connect.

Phase 1 scores those axes and logs. The action is always `log`.
`blocked` is always 0.

### Known gap: the signing seed

Anyone who can read the seed file in the state directory can re-sign a
new baseline. The seed is not in atex, but it is still a file. Protecting
that seed on a privileged maintenance path, and refusing writes to that
path from the watcher, is later work. Do not copy `state/seed` or any
generated key into a repository, ticket, or chat.

atex 0.4.8 only stores and recalls the signed envelope
(`atex_remember` / `atex_recall` under `manual::tesseract::baseline`).
It does not compile kernel maps. A separate loader copies inodes into a
BPF hash map. The kernel never parses an atex page. An inode hit is not a
content check: an in-place edit keeps the inode and changes the hash.

### ARTEX

This phase does not claim to stop ARTEX. It would log some of the shapes
described in the FLASH. It would not see a slow, in-policy use of a stolen
token.

ARTEX is real. FBI FLASH-20261113-001 (13 November 2026) is the primary
citation:

- [https://www.ic3.gov/CSA/2026/261113.Pdf](https://www.ic3.gov/CSA/2026/261113.Pdf)

The FLASH describes ARTEX as an open-source, LLM-driven, multi-agent
penetration-testing platform written in Go.

## Measured timings (and caveats)

These numbers come from one shadow-mode demo on a cloud test machine
(kernel `6.12.113+`, 13-file baseline, observe-only tracepoints). They are
not a benchmark suite, not an LSM hook, and not a promise about your
hardware.

| Measure | Result | Caveat |
|---|---|---|
| Full recheck, 13 files | about 45 ms and 48 ms (`check_ns` 44764310, 47972436) | Dominated by userspace read and SHA-256 of those files |
| Per file | about 3.4 ms and 3.7 ms (`ns_per_file` 3443408, 3690187) | Same run; not a kernel path |
| Four-axis evaluation | 6–7 ns average over 10 000 calls | Pure userspace function, not a kernel gate |
| BPF hash lookup | 81 ns, 95 ns, and 140 ns on demo exec/connect samples | `lookup_ns` is two `bpf_ktime_get_ns` calls around eight map lookups, divided by eight. It is an upper bound on one lookup, not a bare in-kernel probe |

On that demo, a planted in-place file edit was flagged, a fake program
running from `/tmp` that connected out on port 4444 was flagged, and
nothing was blocked. The planted file stayed readable and the planted
connector exited 0.

## Build

Requires the Helium compiler (`hc`) and, for the optional loader, clang
and libbpf. Helium is not vendored. With `hc` built from
[Amnibro/helium](https://github.com/Amnibro/helium):

```sh
HC_LIB=/path/to/helium/hc/lib hc build angels/amni-tesseract/tess_watch.amni -o tess

clang -O2 -g -target bpf -D__TARGET_ARCH_x86 \
  -I/usr/include/x86_64-linux-gnu -I/usr/include \
  -c angels/amni-tesseract/bpf/tess_observe.bpf.c -o tess_observe.bpf.o
cc -O2 -I angels/amni-tesseract/bpf angels/amni-tesseract/bpf/tess_load.c \
  -lbpf -lelf -lz -o tess-load
```

`atex` must be on `PATH`. The loader needs root where unprivileged BPF is
disabled. It does not pin maps and it does not stay running.

Tests (atex on `PATH`):

```sh
HC=/path/to/hc HC_LIB=/path/to/helium/hc/lib angels/amni-tesseract/tools/run-tests.sh
```

A local shadow demo, still audit-only:

```sh
angels/amni-tesseract/tools/shadow-demo.sh
```

## Run

```sh
tess baseline --state DIR --root FIXTURE [--host]
tess check --state DIR --root FIXTURE [--host]
tess audit --events events.txt
tess net
sudo ./tess-load --obj tess_observe.bpf.o --inodes DIR/inodes.txt --seconds 2
```

`--host` adds a short, explicit host list (`/proc/version`, a few
binaries, `/etc/os-release`, `/etc/passwd`). `/etc/shadow` is not read.
Keep `DIR` private: that is where the signing seed is written.

## Status

Audit only. Not a release. The following are not in this phase and have
not been verified here:

- BPF LSM attach or any deny. Tracepoints cannot return `EPERM`. The
  loader will not load an `lsm/` section.
- fs-verity, cgroup freeze, XDP, Landlock, AppArmor, or a classifier
- Protection of the signing seed against a local reader
- IPv6 flow decoding (`/proc/net/tcp6` is opened and not decoded)
- Raw sockets in the live `/proc/net/tcp` scan (the rule is unit-tested)
- A full-disk baseline
- Unprivileged BPF
- Stopping an ARTEX operator

See [docs/amni-tesseract.md](docs/amni-tesseract.md) for the design notes.

## License

The Helium watcher, tests, and documentation are licensed under the
Apache License 2.0, Copyright 2026 Amniscient LLC. See [LICENSE](LICENSE).

The observe-only BPF program in `angels/amni-tesseract/bpf/tess_observe.bpf.c`
is marked `Dual BSD/GPL` because the helpers it calls are GPL-only.
Shipping that object under a non-GPL-compatible license would make the
kernel reject it. The loader links libbpf (BSD/LGPL); Apache-2.0 is
compatible with that use.
