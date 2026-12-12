# amni-tesseract

amni-tesseract is a shadow-mode integrity and audit tool for Linux. It signs a SHA-256 baseline of kernel, boot, binary and config files, rechecks that baseline for modified, added and removed files, scores events on four axes and flags odd per-process connections. Every command logs its findings and returns `blocked=0`.

## Architecture

The code lives in `angels/amni-tesseract/`. The rules, snapshot, signature and command line are written in [Helium](https://github.com/Amnibro/helium). C is used only for the BPF observer and its loader.

| File | Role |
|---|---|
| `tess_watch.amni` | Command line: `baseline`, `check`, `audit`, `net`, `latency`. |
| `tess_snap.amni` | Collects file records with `statx` and SHA-256, manages the seed, stores and recalls the envelope through `atex serve`, writes `inodes.txt` and reads `/proc/net/tcp`. |
| `tess_base.amni` | Record and drift types, path classification, canonical text (`TESS1`), parsing and the three-way diff. |
| `tess_sign.amni` | Ed25519 sealing and opening of the `TESSENV1` envelope. |
| `tess_axes.amni` | Four-axis scoring: who, what, how, when. |
| `tess_net.amni` | Connection flag rules: raw, tmp-exe, unusual-port, burst. |
| `bpf/tess_observe.bpf.c` | Tracepoint programs on `sched_process_exec` and `sys_enter_connect` that send events to a 256 KiB ring buffer. |
| `bpf/tess_load.c` | Loader that attaches the tracepoints, loads `inodes.txt` into a 4096-entry hash map and prints events for a set time. |
| `bpf/tess_event.h` | Event layout shared by the BPF program and the loader. |
| `tools/run-tests.sh` | Builds and runs the five test programs. |
| `tools/shadow-demo.sh` | End-to-end demo with a planted edit and a planted connector. |

Data flow for a baseline:

1. `tess_snap` records each file's class, device, inode, mode, size and SHA-256.
2. `tess_base` sorts the records by path and writes canonical `TESS1` text. The text carries the host flag and the root path.
3. `tess_sign` signs that text with Ed25519 and wraps it as `TESSENV1`: a `pub` line, a `sig` line, then the text.
4. `tess_snap` stores the envelope in atex under `manual::tesseract::baseline` and reads it back to confirm the stored copy matches.
5. The envelope is cached as `DIR/baseline.env` and the inode list is written to `DIR/inodes.txt`.

On `check`, the envelope comes back from atex, the signature is verified, the same paths are rescanned and `tess_base` reports the drift.

## Features

**Signed baseline** (`tess_watch.amni`, `tess_snap.amni`, `tess_sign.amni`). `baseline` hashes up to 512 files. A `--root` directory contributes its `kernel/`, `boot/`, `bin/` and `config/` subtrees to a depth of two. `--host` adds `/proc/version`, `/bin/bash`, `/bin/ls`, `/usr/bin/python3`, `/usr/bin/sudo`, the x86-64 dynamic linker, `/etc/os-release`, `/etc/passwd` and the files under `/boot`. `tess_sign_test` checks the Ed25519 code against RFC 8032 test 1.

**Drift recheck** (`tess_base.amni`). `check` prints `sig=ok` or `sig=bad`. With a good signature it rescans and prints `drift N` followed by one `modified`, `added` or `removed` line per file. A file counts as modified when its size, inode, mode, device or SHA-256 changed, so an in-place edit is caught. `check` uses the roots and host flag stored in the baseline. It also prints `check_ns`, `ns_per_file`, `load_ns` and `axis_eval_ns`. On this machine a 13-file recheck took 37 to 41 ms, about 3 ms per file.

**Four-axis audit** (`tess_axes.amni`). `audit` scores each event line and prints one result per axis plus `violation=`.

| Axis | Violation when |
|---|---|
| Who | The subject is unknown, the how bits include `memfd`, or a browser or mail parent spawned a shell. |
| What | An unknown, untrusted, browser or mail role reads a secret tier or higher. A non-OS role reads or writes the TCB. A role other than OS or toolchain writes persistence or higher. |
| How | `memfd`, writable-exec, user namespace or raw socket is set. `ptrace` touches a secret tier or higher. `io_uring` comes from a non-OS role. |
| When | 20 or more failures, 8 or more connections, or the full chain download, chmod, exec, secret read, connect. |

One evaluation takes about 5 ns averaged over 10,000 calls.

**Network watch** (`tess_net.amni`, `tess_snap.amni`). `net` reads established and SYN-sent IPv4 sockets from `/proc/net/tcp`, maps each socket inode to its process through `/proc/*/fd` and `/proc/*/exe`, and flags:

| Flag | Rule |
|---|---|
| `tmp-exe` | The executable is under `/tmp/`, `/dev/shm/`, `/var/tmp/` or is a `memfd:`. |
| `unusual-port` | The peer is not loopback and the remote port is 1 to 32767 and not 22, 53, 80, 123, 443 or 853. |
| `burst` | The same executable holds 8 or more of the listed sockets. |
| `raw` | Raw socket. Covered by `tess_net_test`. The live scan passes 0 for this input because `/proc/net/tcp` lists no raw sockets. |

**Kernel observer** (`bpf/tess_observe.bpf.c`, `bpf/tess_load.c`). The loader attaches both tracepoints, loads `inodes.txt` and prints one line per exec or IPv4 connect with pid, uid, the executable's inode, whether that inode is in the baseline, and `lookup_ns`. For connects it also prints the remote port and address. It detaches after `--seconds` or on SIGINT. The loader refuses any object with an `lsm/` or `lsm.s/` section.

**Latency** (`tess_watch.amni`). `latency` times the four-axis evaluation on its own.

## Install

Requirements: the Helium compiler `hc` with a standard library that includes `crypto.hash`, `crypto.c25519` and `crypto.rand`; `atex` 0.4.8 on `PATH`; and for the observer, clang with libbpf headers plus libbpf, libelf and zlib.

```sh
git clone https://github.com/Amnibro/amni-tesseract
cd amni-tesseract

HC_LIB=/path/to/helium/hc/lib hc build angels/amni-tesseract/tess_watch.amni -o tess

clang -O2 -g -target bpf -D__TARGET_ARCH_x86 \
  -I/usr/include/x86_64-linux-gnu -I/usr/include \
  -c angels/amni-tesseract/bpf/tess_observe.bpf.c -o tess_observe.bpf.o
cc -O2 -I angels/amni-tesseract/bpf angels/amni-tesseract/bpf/tess_load.c \
  -lbpf -lelf -lz -o tess-load
```

## Usage

```sh
tess baseline --state DIR --root FIXTURE [--host]
tess check --state DIR [--root FIXTURE] [--host]
tess audit --events events.txt
tess net
tess latency
sudo ./tess-load --obj tess_observe.bpf.o --inodes DIR/inodes.txt --seconds 2
```

Example baseline and recheck on a 4-file fixture plus the host list:

```
$ tess baseline --state st --root ./fix --host
mode=shadow action=log blocked=0
baseline files 13
baseline key manual::tesseract::baseline
baseline pub bd0a1708...
baseline bytes 1858
blocked 0

$ tess check --state st
mode=shadow action=log blocked=0
sig=ok
check files 13
drift 3
modified /workspace/fix/bin/tool
removed /workspace/fix/boot/grub.cfg
added /workspace/fix/config/new.conf
```

`baseline` writes these files into the state directory:

| Path | Contents |
|---|---|
| `DIR/seed` | 32-byte Ed25519 seed, mode 0600. Created on first use. |
| `DIR/atex/` | atex store holding the envelope under `manual::tesseract::baseline`. |
| `DIR/baseline.env` | Cached copy of the envelope. |
| `DIR/inodes.txt` | One `inode class` pair per file, for `tess-load --inodes`. |
| `DIR/rpc-in`, `DIR/rpc-out` | JSON-RPC request and response files for `atex serve`. |

Event file format for `audit`: one event per line, ten space-separated integers in this order: `role known lineage shell tier writing how fails conns seq`. Blank lines and lines starting with `#` are skipped.

| Field | Values |
|---|---|
| `role`, `lineage` | 0 unknown, 1 OS, 2 toolchain, 3 browser, 4 mail, 5 shell, 6 untrusted |
| `tier` | 0 public, 1 user, 2 secret, 3 persistence, 4 TCB |
| `how` | Bit mask: 1 memfd, 2 writable-exec, 4 user namespace, 8 ptrace, 16 raw socket, 32 io_uring |
| `seq` | Bit mask: 1 download, 2 chmod, 4 exec, 8 secret read, 16 connect |

```
$ tess audit --events events.txt
mode=shadow action=log blocked=0
audit who=violation what=violation how=violation when=pass violation=1 action=log blocked=0
audit who=pass what=pass how=pass when=pass violation=0 action=log blocked=0
audit who=pass what=pass how=pass when=violation violation=1 action=log blocked=0
audit events 3
audit violations 2
blocked 0
```

Exit codes: 0 on a completed command, 2 on a usage error or a failed state, seed, atex or read step.

Full demo with a planted edit and a `/tmp` connector on port 4444:

```sh
angels/amni-tesseract/tools/shadow-demo.sh
```

The demo reads `TESS` (default `/tmp/tess_watch`), `LOAD` (`/tmp/tess-load`), `OBJ` (`/tmp/tess_observe.bpf.o`) and `DEMO` (`/tmp/tess-shadow-demo`). It runs the BPF step when `LOAD` is executable and `OBJ` exists.

## Configuration

There is no config file. Behavior is set by command-line flags and by environment variables in the scripts.

| Name | Where | Meaning |
|---|---|---|
| `--state DIR` | `baseline`, `check` | State directory. `baseline` creates it. |
| `--root DIR` | `baseline`, `check` | Fixture root with `kernel/`, `boot/`, `bin/`, `config/`. On `check` the stored root is used when the baseline has one. |
| `--host` | `baseline`, `check` | Adds the fixed host list. |
| `--events FILE` | `audit` | Event file. |
| `--obj FILE` | `tess-load` | BPF object. Required. |
| `--inodes FILE` | `tess-load` | Inode list from `baseline`. |
| `--seconds N` | `tess-load` | Attach time. Default 2, minimum 1. |
| `HC` | `run-tests.sh` | Helium compiler. Default `hc`. |
| `HC_LIB` | `hc`, `run-tests.sh` | Helium standard library directory. Required. |

Fixed thresholds in code: 512 records per snapshot (`TS_CAP`), 319-byte path limit (`TB_PATH`), 20 failures and 8 connections on the when axis, burst at 8 sockets, 256 sockets per network scan.

## Tests

```sh
HC=/path/to/hc HC_LIB=/path/to/helium/hc/lib angels/amni-tesseract/tools/run-tests.sh
```

| Test | Covers |
|---|---|
| `tess_base_test` | Classification, canonical order, parse, modified, added and removed diffs. |
| `tess_axes_test` | 20 four-axis cases, the log action for every mode, tier classification. |
| `tess_net_test` | Allow-listed ports, ephemeral ports, loopback, tmp and memfd executables, raw, burst. |
| `tess_sign_test` | RFC 8032 test 1, seal and open round trip, flipped envelope byte. |
| `tess_tamper_test` | atex store and recall, planted edit reported as `modified`, added file, bad signature. `atex` must be on `PATH`. |

Result on 2026-12-11 with `hc` 0.7 and atex 0.4.8: all five tests pass, `fails 0` in each.

## Roadmap

- Pin the trusted public key outside the envelope and compare it on `check`.
- Keep the signing seed on a privileged maintenance path.
- BPF LSM hooks with deny for enforcement after the shadow period.
- Decode IPv6 flows from `/proc/net/tcp6`.
- Detect raw sockets in the live network scan.
- Baseline a full disk instead of the fixed host list and fixture roots.
- fs-verity, Landlock and cgroup freeze layers.

## License

Apache License 2.0, Copyright 2026 Amniscient LLC. See [LICENSE](LICENSE). The BPF program `bpf/tess_observe.bpf.c` is `Dual BSD/GPL` because the helpers it calls are GPL-only.
