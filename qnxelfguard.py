#!/usr/bin/env python3
"""QNX ELF Guard — host-side hardening auditor for QNX 8.0 binaries.

Runs on any Linux/macOS/Windows host (Python 3, standard library only).
It parses ELF program/section headers directly — no QNX SDP, no binutils,
no target hardware required — and reports the mistakes that otherwise only
surface after an image boots (or fails to) on QEMU / Raspberry Pi 5:

  * wrong-CPU binary for the intended target (mkifs does not catch this)
  * missing / legacy QNX runtime linker (ldqnx-64.so.2 vs old libc.so links)
  * executable stack, missing RELRO / BIND_NOW, non-PIE executable
  * DT_RPATH / DT_RUNPATH pointing at writable or relative paths
  * no stack-canary reference, unstripped symbol table shipped to target
  * unexpected DT_NEEDED libraries (legacy libc.so.4/5 sonames)

Usage:
  python3 qnxelfguard.py audit <elf> [<elf> ...] [--target aarch64le|x86_64|armle]
  python3 qnxelfguard.py audit build/ --json

Exit code: 0 = no blocking findings, 1 = blocking findings, 2 = usage/parse error.
"""
from __future__ import annotations

import argparse
import json
import os
import struct
import sys
from dataclasses import dataclass, field, asdict

MACHINES = {3: "x86", 40: "armle", 62: "x86_64", 183: "aarch64le", 243: "riscv"}
TARGET_MACHINE = {"x86_64": 62, "aarch64le": 183, "armle": 40, "x86": 3}
PT_LOAD, PT_DYNAMIC, PT_INTERP = 1, 2, 3
PT_GNU_RELRO, PT_GNU_STACK = 0x6474E552, 0x6474E551
DT_NULL, DT_NEEDED, DT_RPATH, DT_RUNPATH = 0, 1, 15, 29
DT_BIND_NOW, DT_FLAGS, DT_FLAGS_1 = 24, 30, 0x6FFFFFFB
DF_BIND_NOW, DF_1_NOW, DF_1_PIE = 0x8, 0x1, 0x8000000
ET_EXEC, ET_DYN = 2, 3
LEGACY_LIBC = {"libc.so.4", "libc.so.5"}
QNX_INTERPS = ("ldqnx-64.so.2", "ldqnx.so.2")


@dataclass
class Finding:
    rule: str
    severity: str  # block | warn | info
    message: str


@dataclass
class Report:
    path: str
    machine: str = "unknown"
    elf_class: int = 0
    interp: str | None = None
    needed: list = field(default_factory=list)
    findings: list = field(default_factory=list)
    score: int = 100

    def add(self, rule, severity, message):
        self.findings.append(Finding(rule, severity, message))


class ELFError(ValueError):
    pass


def _cstring(data: bytes, off: int) -> str:
    end = data.find(b"\x00", off)
    if end < 0:
        end = len(data)
    return data[off:end].decode("utf-8", "replace")


def audit(path: str, target: str | None = None) -> Report:
    with open(path, "rb") as fh:
        data = fh.read()
    rep = Report(path=path)
    if len(data) < 64 or data[:4] != b"\x7fELF":
        raise ELFError(f"{path}: not an ELF file")
    elf_class = data[4]           # 1=32-bit, 2=64-bit
    endian = "<" if data[5] == 1 else ">"
    rep.elf_class = 32 if elf_class == 1 else 64
    is64 = elf_class == 2
    try:
        if is64:
            (e_type, e_machine) = struct.unpack_from(endian + "HH", data, 16)
            e_phoff = struct.unpack_from(endian + "Q", data, 32)[0]
            e_shoff = struct.unpack_from(endian + "Q", data, 40)[0]
            e_phentsize, e_phnum = struct.unpack_from(endian + "HH", data, 54)
            e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(endian + "HHH", data, 58)
        else:
            (e_type, e_machine) = struct.unpack_from(endian + "HH", data, 16)
            e_phoff = struct.unpack_from(endian + "I", data, 28)[0]
            e_shoff = struct.unpack_from(endian + "I", data, 32)[0]
            e_phentsize, e_phnum = struct.unpack_from(endian + "HH", data, 42)
            e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(endian + "HHH", data, 46)
    except struct.error as exc:
        raise ELFError(f"{path}: truncated ELF header") from exc
    rep.machine = MACHINES.get(e_machine, f"machine-{e_machine}")

    # --- program headers -------------------------------------------------
    phdrs = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        if off + e_phentsize > len(data):
            break
        if is64:
            p_type, p_flags = struct.unpack_from(endian + "II", data, off)
            p_offset, _va, _pa, p_filesz = struct.unpack_from(endian + "QQQQ", data, off + 8)
        else:
            p_type, p_offset = struct.unpack_from(endian + "II", data, off)
            p_filesz = struct.unpack_from(endian + "I", data, off + 16)[0]
            p_flags = struct.unpack_from(endian + "I", data, off + 24)[0]
        phdrs.append((p_type, p_flags, p_offset, p_filesz))

    types = {p[0] for p in phdrs}
    for p_type, p_flags, p_offset, p_filesz in phdrs:
        if p_type == PT_INTERP:
            rep.interp = _cstring(data, p_offset)
        if p_type == PT_GNU_STACK and (p_flags & 0x1):
            rep.add("QEG001", "block", "GNU_STACK is executable (RWE stack) — rebuild without execstack")
    if PT_GNU_STACK not in types:
        rep.add("QEG002", "warn", "no PT_GNU_STACK header — stack executability is loader-default, not explicit")
    if PT_GNU_RELRO not in types and e_type in (ET_EXEC, ET_DYN):
        rep.add("QEG003", "warn", "no PT_GNU_RELRO — GOT stays writable after relocation")

    # --- dynamic entries ---------------------------------------------------
    bind_now = pie_flag = False
    rpaths = []
    dyn = next((p for p in phdrs if p[0] == PT_DYNAMIC), None)
    if dyn:
        _, _, d_off, d_size = dyn
        entsize = 16 if is64 else 8
        raw, strtab_off = [], None
        for j in range(d_size // entsize):
            off = d_off + j * entsize
            if off + entsize > len(data):
                break
            if is64:
                tag, val = struct.unpack_from(endian + "qQ", data, off)
            else:
                tag, val = struct.unpack_from(endian + "iI", data, off)
            if tag == DT_NULL:
                break
            raw.append((tag, val))
            if tag == 5:  # DT_STRTAB (virtual address; map via PT_LOAD below)
                strtab_off = val
        # translate DT_STRTAB vaddr -> file offset
        file_strtab = None
        if strtab_off is not None:
            for p_type, _f, p_offset, p_filesz in phdrs:
                if p_type != PT_LOAD:
                    continue
                if is64:
                    va = struct.unpack_from(endian + "Q", data, e_phoff + phdrs.index((p_type, _f, p_offset, p_filesz)) * e_phentsize + 16)[0]
                else:
                    va = struct.unpack_from(endian + "I", data, e_phoff + phdrs.index((p_type, _f, p_offset, p_filesz)) * e_phentsize + 8)[0]
                if va <= strtab_off < va + p_filesz:
                    file_strtab = p_offset + (strtab_off - va)
                    break
            if file_strtab is None:
                file_strtab = strtab_off if strtab_off < len(data) else None
        for tag, val in raw:
            if tag == DT_NEEDED and file_strtab is not None:
                rep.needed.append(_cstring(data, file_strtab + val))
            elif tag in (DT_RPATH, DT_RUNPATH) and file_strtab is not None:
                rpaths.append(_cstring(data, file_strtab + val))
            elif tag == DT_BIND_NOW:
                bind_now = True
            elif tag == DT_FLAGS and (val & DF_BIND_NOW):
                bind_now = True
            elif tag == DT_FLAGS_1:
                bind_now = bind_now or bool(val & DF_1_NOW)
                pie_flag = bool(val & DF_1_PIE)
    if PT_GNU_RELRO in types and not bind_now:
        rep.add("QEG004", "warn", "RELRO present but no BIND_NOW — partial RELRO only (add -Wl,-z,now)")
    if e_type == ET_EXEC:
        rep.add("QEG005", "warn", "ET_EXEC (non-PIE) executable — no ASLR base randomisation (build -fPIE -pie)")
    elif e_type == ET_DYN and rep.interp and not pie_flag:
        rep.add("QEG005", "info", "ET_DYN with interpreter but no DF_1_PIE flag — verify it is a PIE, not a shared object")
    for rp in rpaths:
        for part in rp.split(":"):
            if part and not part.startswith("/"):
                rep.add("QEG006", "block", f"relative RPATH/RUNPATH entry '{part}' — library hijack risk")
            elif part.startswith(("/tmp", "/var/tmp")):
                rep.add("QEG006", "block", f"RPATH/RUNPATH points into writable '{part}'")
    for lib in rep.needed:
        if lib in LEGACY_LIBC:
            rep.add("QEG007", "block", f"links legacy {lib} — QNX 8.0 ships libc.so.6; rebuild with SDP 8.0")

    # --- QNX identity -------------------------------------------------------
    if rep.interp:
        base = os.path.basename(rep.interp)
        if base in QNX_INTERPS:
            rep.add("QEG008", "info", f"QNX runtime linker confirmed: {rep.interp}")
        elif "libc.so" in base:
            rep.add("QEG008", "block", f"interpreter is {rep.interp} — pre-8.0 style link; QNX 8.0 uses standalone ldqnx-64.so.2 in /usr/lib")
        else:
            rep.add("QEG008", "warn", f"interpreter {rep.interp} is not a QNX ldqnx — is this really a QNX binary?")
    elif e_type == ET_EXEC:
        rep.add("QEG008", "warn", "statically linked or no PT_INTERP — cannot confirm QNX runtime linkage")

    # --- target match ---------------------------------------------------------
    if target:
        want = TARGET_MACHINE[target]
        if e_machine != want:
            rep.add("QEG009", "block", f"built for {rep.machine} but target is {target} — mkifs will happily pack the wrong CPU")
        else:
            rep.add("QEG009", "info", f"architecture matches target {target}")

    # --- sections: canary + stripped -----------------------------------------
    section_names, has_symtab = [], False
    if e_shoff and e_shnum and e_shentsize:
        shdrs = []
        for i in range(e_shnum):
            off = e_shoff + i * e_shentsize
            if off + e_shentsize > len(data):
                break
            name_idx = struct.unpack_from(endian + "I", data, off)[0]
            if is64:
                sh_offset = struct.unpack_from(endian + "Q", data, off + 24)[0]
            else:
                sh_offset = struct.unpack_from(endian + "I", data, off + 16)[0]
            shdrs.append((name_idx, sh_offset))
        if 0 <= e_shstrndx < len(shdrs):
            str_base = shdrs[e_shstrndx][1]
            section_names = [_cstring(data, str_base + n) for n, _ in shdrs]
        has_symtab = ".symtab" in section_names
    if b"__stack_chk_fail" not in data and b"__stack_chk_guard" not in data:
        rep.add("QEG010", "warn", "no stack-canary reference (__stack_chk_fail) — build with -fstack-protector-strong")
    if has_symtab:
        rep.add("QEG011", "info", "unstripped (.symtab present) — strip before packing into the IFS image")

    penalty = {"block": 25, "warn": 8, "info": 0}
    rep.score = max(0, 100 - sum(penalty[f.severity] for f in rep.findings))
    return rep


def collect(paths):
    out = []
    for p in paths:
        if os.path.isdir(p):
            for root, _dirs, files in os.walk(p):
                for name in sorted(files):
                    out.append(os.path.join(root, name))
        else:
            out.append(p)
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(prog="qnxelfguard", description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("audit", help="audit ELF binaries destined for a QNX 8.0 image")
    a.add_argument("paths", nargs="+", help="ELF files or directories to scan")
    a.add_argument("--target", choices=sorted(TARGET_MACHINE), help="intended QNX target CPU")
    a.add_argument("--json", action="store_true", help="machine-readable output (CI friendly)")
    args = ap.parse_args(argv)

    reports, errors = [], []
    for path in collect(args.paths):
        try:
            reports.append(audit(path, args.target))
        except (ELFError, OSError) as exc:
            errors.append(str(exc))
    blocking = any(f.severity == "block" for r in reports for f in r.findings)

    if args.json:
        print(json.dumps({"reports": [asdict(r) for r in reports], "errors": errors}, indent=2))
    else:
        for r in reports:
            print(f"\n{r.path}  [{r.machine}, {r.elf_class}-bit]  score {r.score}/100")
            if r.interp:
                print(f"  interp : {r.interp}")
            if r.needed:
                print(f"  needed : {', '.join(r.needed)}")
            for f in r.findings:
                mark = {"block": "✗", "warn": "!", "info": "·"}[f.severity]
                print(f"  {mark} {f.rule} {f.message}")
            if not r.findings:
                print("  ✓ clean")
        for e in errors:
            print(f"\n{e}", file=sys.stderr)
        if reports:
            worst = min(r.score for r in reports)
            print(f"\n{len(reports)} file(s), worst score {worst}/100, "
                  f"{'BLOCKING findings present' if blocking else 'no blocking findings'}")
    if errors and not reports:
        return 2
    return 1 if blocking else 0


if __name__ == "__main__":
    sys.exit(main())
