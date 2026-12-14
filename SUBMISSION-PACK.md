# QNX Global Hackathon — submission pack (prepared 2026-12-15 ~01:15 CST)

- Deadline: **2026-12-15 14:00 EST = 2026-12-16 03:00 CST** (official Devpost page)
- Category: **Developer Tooling & Host Tools**
- Cost: **$0** (free entry; no purchase necessary per official rules)
- Status: project built + tested locally; **not yet published/submitted**

## Devpost fields (paste-ready)

**Project name:** QNX ELF Guard

**Tagline:** Catch wrong-CPU binaries, legacy QNX linkers and executable
stacks on your host — before mkifs packs them into a broken image.

**Description:**
QNX ELF Guard is a single-file, zero-dependency Python host tool that audits
ELF binaries destined for a QNX 8.0 image. mkifs will happily pack an x86_64
binary into an aarch64 image; a buildfile still pointing at the pre-8.0
libc.so.5 interpreter builds fine and runs nothing; an executable stack or a
relative RPATH ships silently. ELF Guard parses program and section headers
directly on the development host (Linux/macOS/Windows, no SDP or binutils
required) and reports 11 checks: executable GNU_STACK, missing RELRO /
BIND_NOW, non-PIE executables, relative or writable RPATH/RUNPATH, legacy
libc.so.4/5 linkage, non-ldqnx-64.so.2 interpreters, ELF machine vs intended
target CPU mismatch, missing stack canary, and unstripped symbol tables.
Each binary gets a 0–100 score; blocking findings exit non-zero for CI.
`--json` output makes it scriptable; directory mode audits a whole staging
tree at once.

**How it uses/supports QNX 8.0:** It is a host tool that analyzes software
targeting QNX 8.0: it knows the QNX 8.0 standalone runtime linker
(ldqnx-64.so.2 in /usr/lib), the libc.so.6 soname, and the gcc_ntoaarch64le /
gcc_ntox86_64 target machines. `examples/` ships a QNX 8.0 C program plus the
qcc Makefile (hardened flags: -fPIE -pie -fstack-protector-strong
-Wl,-z,relro,-z,now,-z,noexecstack) that produces a binary for it to audit.

**Build/run instructions:** QNX 8.0; targets gcc_ntoaarch64le (Raspberry Pi 5)
and gcc_ntox86_64 (QEMU); toolchain SDP 8.0 qcc for the example, Python 3
stdlib only for the auditor. `python3 qnxelfguard.py audit <elf> --target
aarch64le`. Tests: `python3 -m unittest discover -s tests -v` (7 tests).

**Built with:** python, elf, qnx-8.0, security

## Honest gaps before submitting

1. **Public repo** — needs creating `qnx-elf-guard` on GitHub (12Linli) and
   pushing this folder (MIT LICENSE already included, detectable in About).
2. **Demo video <3 min, public YouTube** — script below; recording is
   terminal-only (no SDP needed). Upload to @oyolo12 may hit the pending
   phone-verification step.
3. **No real SDP compile yet** — the example app has not been compiled with
   qcc (no SDP licence on this machine); the auditor is verified against
   synthetic QNX-shaped ELF fixtures + real host binaries. Do not claim
   otherwise in the submission. If OYOLO installs QNX Everywhere (free,
   non-commercial), one `make` + audit run upgrades the evidence.
4. Competition reality check: several buildfile-linter host tools already
   entered (one SDP-verified). This entry is differentiated (binary
   hardening vs buildfile linting) but win probability is modest — it is a
   free, ready shot, not a sure thing.

## 90-second demo script

1. (0:00) "mkifs packs whatever you give it — including the wrong CPU."
   Show `audit app --target aarch64le` on an x86_64 binary → QEG009 block.
2. (0:25) Audit a legacy-linked binary → QEG007/QEG008 (libc.so.5, old
   interpreter) explained in one line each.
3. (0:50) Audit the hardened example → score, interp ldqnx-64.so.2 confirmed.
4. (1:10) `--json` + exit code in a build script; directory mode.
5. (1:25) Close: single file, stdlib only, MIT, link in description.
