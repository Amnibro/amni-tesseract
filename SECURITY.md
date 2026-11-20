# Security policy

amni-tesseract is **experimental shadow-mode software**. Phase 1 is
audit-only. It does not block, freeze, or enforce. Please do not file
reports that assume it is a completed defense.

## Known limitations (not new vulnerabilities)

Please do not open a vulnerability report solely for these documented
gaps. They are already in the README and `docs/amni-tesseract.md`:

- **Signing seed.** Anyone who can read the seed file in the state
  directory can re-sign a baseline. The seed is not stored in atex, but
  it is still a file. Protecting it is later work.
- **No enforcement.** Tracepoints return 0. The loader refuses `lsm/`
  sections. `blocked` is always 0.
- **Inode map is not a content check.** An in-place edit keeps the inode
  and can remain "known" in the BPF map until a new inode list is loaded.
  The signed userspace recheck is what flags a hash change.
- **atex does not compile kernel maps.** It only stores and recalls the
  signed envelope.
- **Passwords and the TPM are assumed compromised** and are not used as
  the trust root.

## Reporting a vulnerability

If you find a security issue that is **not** one of the documented gaps
above (for example, a signature-bypass in `ts_open`, a memory-safety bug
in the loader, or a way the observer can be silently disabled while
still reporting success), please report it privately.

Use [GitHub private vulnerability reporting](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability)
on this repository when it is enabled. Do not open a public issue, and
do not attach signing seeds, private keys, host baselines from a real
machine, or other secrets.

We will acknowledge reports and work on a fix before any public
disclosure.

## Operational safety

- Do not commit `state/`, `seed`, `*.pem`, or other key material.
- Do not attach LSM programs from this tree; this phase has none, and the
  loader is written to refuse them.
- Generated baselines and public keys from a live host are local state.
  They do not belong in a pull request.
