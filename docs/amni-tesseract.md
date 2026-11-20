# amni-tesseract, phase 1 (shadow)

Phase 1 watches. It records a signed baseline, rechecks it, scores events on four axes, and notes odd connections. It does not block, freeze, tarpit, or change host settings.

The code is in `angels/amni-tesseract/`. The pure rules are Helium. The only C is an observe-only BPF program and the small loader that attaches it. Nothing in this tree installs itself, and nothing here turns on a sysctl, a sudo rule, polkit, kernel lockdown, or package signing.

## What this phase trusts

Passwords and the TPM are assumed stolen. Phase 1 does not ask for either. A baseline is a canonical text of file identity and SHA-256, signed with Ed25519. The signature is checked before a recheck is believed. The seed stays in the state directory and is never written into atex, because an atex knowledge base is readable by the assistant that uses it. The public key travels with the envelope.

That is not a finished trust root. Anyone who can read the seed can sign a new baseline. Putting the seed only on a privileged maintenance path, and refusing writes to that path from the watcher, is later work. Phase 1 keeps the watcher and the loader as different programs: `tess_watch.amni` decides and logs, `bpf/tess_load.c` only loads tracepoints and copies an inode list into a map.

## The four axes, in audit mode

An event is a pass only when all four hold:

1. **Who.** The executable is in the signed baseline, it is not a `memfd` exec, and a browser or mail parent did not spawn a shell.
2. **What.** An unknown, untrusted, browser, or mail role does not read a secret path. Only the OS role reads or writes the trusted computing base. Only the OS role and the toolchain write persistence paths.
3. **How.** No `memfd`, writable-exec, unprivileged user namespace, or raw socket. `ptrace` of a secret is a violation. `io_uring` from anything but the OS role is a violation.
4. **When.** Twenty or more failures in the caller's window, eight or more connections, or the full chain download → chmod → exec → secret read → connect.

`ta_action` returns log for every mode, including values that are not shadow mode. There is no result in this tree that means block or freeze.

## What the spec got right, and what changed

The spec's shape is kept: four axes, a signed baseline outside the password and the TPM, a privileged loader that is not the watcher, and a shadow period before any deny. These parts did not survive contact with the machine and the tools:

- **atex does not compile kernel maps.** atex 0.4.8 is a userspace exact-match store (`atex_remember` / `atex_recall`, newline JSON-RPC to `atex serve`). Phase 1 stores the signed envelope there under `manual::tesseract::baseline`. A separate loader inserts inodes into a BPF hash map. The kernel never parses an atex page.
- **Phase 1 does not attach BPF LSM.** This kernel has `CONFIG_BPF_LSM=y` and `bpf` in the active LSM list, so a later phase can attach there. A mistake in an LSM program can deny execs for the whole machine. The loader refuses any `lsm/` section. It attaches `sched_process_exec` and `sys_enter_connect` only, and those programs return 0.
- **An inode hit is not integrity.** The BPF map is keyed by inode. An in-place edit keeps the inode and changes the hash. The signed recheck flags that. The map still says "known" until someone loads a new inode list. The demo does this on purpose.
- **No fs-verity, Landlock, AppArmor, XDP, cgroup freeze, or classifier.** Those are later layers. Shadow mode has nowhere to put them.
- **The host list is explicit.** This VM's kernel is `6.12.113+`, not `7.3.4-arch1-2`, and `/boot` is empty. The host snapshot hashes `/proc/version`, a few binaries (`bash`, `ls`, `python3`, `sudo`, the dynamic linker when present), and `/etc/os-release` plus `/etc/passwd`. A fixture directory supplies the kernel, boot, bin, and config classes so a tamper can be planted without editing the real system. `/etc/shadow` is not read.
- **"Nanoseconds in the kernel" was not assumed.** The numbers below are what this VM measured.

## ARTEX

The spec cites an FBI advisory about an autonomous attack framework called ARTEX, via an Industrial Cyber article. That advisory is real. The PDF at `https://www.ic3.gov/CSA/2026/261113.Pdf` is FLASH-20261113-001, dated 13 November 2026 (PDF 1.7, 13 pages, `Last-Modified` 17 November 2026). Its text describes ARTEX as an open-source, LLM-driven, multi-agent penetration-testing platform written in Go, used against many sectors including energy, manufacturing, and telecommunications. The Industrial Cyber write-up matches that FLASH. The claim stays, and the FLASH is the primary citation.

Phase 1 does not claim to stop ARTEX. It only logs velocity-shaped patterns and odd connections.

## Build and test

Helium is not vendored. With `hc` built from [Amnibro/helium](https://github.com/Amnibro/helium):

```sh
HC=/path/to/hc HC_LIB=/path/to/helium/hc/lib angels/amni-tesseract/tools/run-tests.sh
```

`atex` must be on `PATH` for the tamper test, which stores the envelope and reads it back. The BPF pieces:

```sh
clang -O2 -g -target bpf -D__TARGET_ARCH_x86 \
  -I/usr/include/x86_64-linux-gnu -I/usr/include \
  -c angels/amni-tesseract/bpf/tess_observe.bpf.c -o tess_observe.bpf.o
cc -O2 -I angels/amni-tesseract/bpf angels/amni-tesseract/bpf/tess_load.c \
  -lbpf -lelf -lz -o tess-load
```

`tess-load` needs root because `kernel.unprivileged_bpf_disabled` is 2 here. It does not pin maps and it exits on its own.

## Measured on this VM

Shadow recheck of 13 files (the host list plus a four-file fixture), after the signature check:

| Measure | Result |
|---|---|
| Full recheck | 42–48 ms (`check_ns` 44764310 and 47972436) |
| Per file | 3.4–3.7 ms (`ns_per_file` 3443408 and 3690187), dominated by reading and hashing |
| Four-axis evaluation | 6–7 ns average over 10 000 calls (`axis_eval_ns`) |
| BPF hash lookup | 81, 95, and 140 ns on the demo's exec and connect samples |

`lookup_ns` is two `bpf_ktime_get_ns` calls around eight map lookups, divided by eight. It is an upper bound on one lookup, not a bare probe, and it is not an LSM hook. The userspace 6 ns figure is the pure four-axis function, not a kernel gate.

## Verified

- Ed25519 matches RFC 8032 test 1 (empty message). A flipped envelope byte fails verification.
- Creating a baseline, storing it through atex, and reading it back.
- An in-place edit of a fixture binary is reported as `modified`. An added file is reported as `added`. A clean tree reports `drift 0`.
- The four-axis cases in `tess_axes_test.amni`, including "every axis fails and the action is still log".
- Network rules in `tess_net_test.amni`: allow-listed ports, loopback, `/tmp` and `memfd` executables, raw sockets, bursts, and ephemeral peer ports.
- A live shadow run: the planted file stayed readable, the planted connector exited 0, one `/tmp` connection was flagged, a tracepoint saw an unknown process connect to `203.0.113.10:4444`, and `kernel.io_uring_disabled` was still 0 afterwards.

## Not verified

- Attaching or denying with BPF LSM. The loader will not load an `lsm/` section.
- Any in-kernel allow/deny. Tracepoints cannot return `EPERM`.
- fs-verity, cgroup freeze, XDP, Landlock, AppArmor, or a local classifier.
- That the signing seed is safe from a process that can read the state directory.
- IPv6 flows. `/proc/net/tcp6` is opened and not decoded.
- Raw sockets in the live scan. `/proc/net/tcp` does not list `SOCK_RAW`. The raw-socket rule is unit-tested only.
- A full disk baseline. The host list is the paths named above.
- Unprivileged BPF. The loader is root-only on this kernel.
- That these checks would stop an ARTEX operator. They would log some of the shapes the FLASH describes. They would not see a slow, in-policy use of a stolen token.
