# QNX ELF Guard

**Host-side hardening auditor for QNX 8.0 binaries.** Catch the wrong-CPU
binary, the legacy runtime linker, and the executable stack on your Linux /
macOS / Windows development host — before `mkifs` packs them into an image
that fails on QEMU or a Raspberry Pi 5.

Single file, Python 3 standard library only. No QNX SDP, no binutils, no
target hardware needed to run the auditor itself.

## Why

`mkifs` will happily pack an x86_64 binary into an aarch64 image. A buildfile
that still links the pre-8.0 `libc.so.5` interpreter builds fine and then
runs nothing. An RWE stack or a relative `RPATH` ships silently. These are
host-side facts, visible in the ELF headers — so check them on the host, in
CI, in one command.

## Usage

```sh
# audit one binary against its intended target
python3 qnxelfguard.py audit build/app --target aarch64le

# audit a whole staging tree, machine-readable for CI
python3 qnxelfguard.py audit staging/ --target x86_64 --json
```

Exit code `1` when a blocking finding is present, so it drops straight into a
build script or CI step.

## Rules

| Rule | Severity | Check |
|---|---|---|
| QEG001 | block | `PT_GNU_STACK` executable (RWE stack) |
| QEG002 | warn | no `PT_GNU_STACK` — stack executability left to loader default |
| QEG003 | warn | no `PT_GNU_RELRO` — GOT writable after relocation |
| QEG004 | warn | RELRO without `BIND_NOW` (partial RELRO) |
| QEG005 | warn/info | non-PIE `ET_EXEC`, or `ET_DYN` without `DF_1_PIE` |
| QEG006 | block | relative or world-writable `RPATH`/`RUNPATH` entry |
| QEG007 | block | links legacy `libc.so.4`/`libc.so.5` (QNX 8.0 ships `libc.so.6`) |
| QEG008 | block/warn/info | interpreter is not the standalone QNX 8.0 `ldqnx-64.so.2` |
| QEG009 | block | ELF machine ≠ intended target CPU |
| QEG010 | warn | no stack-canary reference (`__stack_chk_fail`) |
| QEG011 | info | unstripped `.symtab` shipped to target |

Each report ends in a 0–100 score (blocking −25, warning −8).

## Building the example QNX target app

`examples/` contains a small QNX 8.0 C program and the `qcc` Makefile used to
produce a binary for auditing. With QNX SDP 8.0 (QNX Everywhere,
non-commercial) installed and `qnxsdp-env.sh` sourced:

```sh
cd examples
make TARGET=aarch64le        # Raspberry Pi 5
make TARGET=x86_64           # QEMU
python3 ../qnxelfguard.py audit hello_qnx --target aarch64le
```

QNX version: 8.0 · Targets: `gcc_ntoaarch64le` (Pi 5), `gcc_ntox86_64`
(QEMU) · Toolchain: SDP 8.0 `qcc`.

## Tests

```sh
python3 -m unittest discover -s tests -v   # 7 tests, synthetic ELF fixtures
```

## License

MIT — see `LICENSE`.
