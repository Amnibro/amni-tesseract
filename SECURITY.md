# Security policy

amni-tesseract runs in shadow mode. It records a signed baseline, rechecks it, scores events on four axes and flags odd connections. Every command logs its findings and prints `blocked=0`.

## Security model

- **Trust root.** A baseline is canonical `TESS1` text of file class, device, inode, mode, size, SHA-256 and path. `tess_sign.amni` signs that text with Ed25519 and wraps it in a `TESSENV1` envelope. Passwords and the TPM are not part of the trust root.
- **Signature check.** `check` recalls the envelope from atex and verifies it before rescanning. A flipped byte in the signature or the text prints `sig=bad`.
- **Public key in the envelope.** `ts_open` verifies the signature against the public key stored inside the same envelope and never compares it with the key derived from `DIR/seed`. An envelope signed with a different key passes as `sig=ok`. Pinning the trusted public key outside the envelope is the first roadmap item.
- **Signing seed.** The 32-byte seed lives in `DIR/seed` with mode 0600 and is never written to atex. Any process that can read the seed can sign a new baseline. Moving the seed to a privileged maintenance path is on the roadmap.
- **Storage.** atex stores and recalls the envelope under `manual::tesseract::baseline`. The loader copies `inodes.txt` into a BPF hash map.
- **Inode map.** The BPF map is keyed by inode. An in-place edit keeps the inode, so the map still reports it as known. The signed recheck in userspace compares SHA-256 and reports the edit as `modified`.
- **Observation.** The BPF programs attach to the `sched_process_exec` and `sys_enter_connect` tracepoints and return 0. The loader refuses any `lsm/` or `lsm.s/` section. BPF LSM enforcement is on the roadmap.
- **Network scan.** `net` reads IPv4 sockets from `/proc/net/tcp`. IPv6 decoding and live raw-socket detection are on the roadmap.

## Reporting a vulnerability

Report security issues privately through [GitHub private vulnerability reporting](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability) on this repository. Include the affected file, the commit and steps to reproduce.

Examples of reportable issues:

- A signature bypass in `ts_open` beyond the public-key pinning gap above
- A memory-safety bug in `bpf/tess_load.c` or the BPF program
- A way to disable the observer while it still reports success

Keep signing seeds, private keys, baselines from a real machine and other secrets out of reports. Reports are acknowledged and fixed before public disclosure.

## Repository hygiene

- `.gitignore` excludes `state/`, `seed`, `**/seed`, `*.seed`, `*.pem`, `*.key`, `*.sk` and `id_ed25519*`.
- Baselines and public keys from a live host stay in local state and out of pull requests.
