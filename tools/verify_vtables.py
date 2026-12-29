#!/usr/bin/env python3
"""
Strict offline ABI verifier for AeroMTK.kext on macOS 27.2 (26B123):
1. Checks EVERY undefined symbol in AeroMTK against BootKernelExtensions.kc.
2. Extracts the compiled Mach-O vtables of AeroMTK, AeroMTKInterface, and AeroMTKEther
   and compares them slot-by-slot against RTW89Wifi.vtable.txt (465 slots),
   RTW89WifiInterface.vtable.txt (678 slots), and RTW89WifiEther.vtable.txt (340 slots).
   --system-abi uses the installed kernel's direct parent targets for 33 inherited
   slots and checks the remaining 1450 against the RTW89 reference.
"""
import argparse
import os
from pathlib import Path
import re
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent
BIN = Path(os.getenv("AEROMTK_BUILD_DIR", ROOT / "build")) / "AeroMTK.kext/Contents/MacOS/AeroMTK"
KC = "/System/Library/KernelCollections/BootKernelExtensions.kc"
VTDIR = ROOT / "tests/abi"
TOOLCHAIN = os.getenv("AEROMTK_TOOLCHAIN")
TOOLS = Path(TOOLCHAIN) / "usr/bin" if TOOLCHAIN else Path()
NM = str(TOOLS / "nm")
OTOOL = str(TOOLS / "otool")

def run(cmd):
    return subprocess.run(cmd, text=True, capture_output=True, check=True).stdout

def kernel_symbols():
    # Imports in other kexts are not evidence of a kernel definition.
    symbols = {}
    for line in run([NM, "-g", KC]).splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[1] in ("T", "S", "D", "B", "A") and re.fullmatch("[0-9a-fA-F]+", parts[0]):
            symbols.setdefault(parts[2], set()).add(int(parts[0], 16))
    return symbols


def check_symbols(binary, symbols):
    undef = {l.split()[-1] for l in run([NM, "-u", binary]).splitlines() if l.strip()}
    missing = sorted(undef - symbols.keys())
    print(f"[1] Undefined symbol check: {len(undef)} imports, {len(missing)} missing")
    for m in missing:
        print(f"  MISSING: {m}")
    return not missing


# Only these inherited slots differ between the RTW89 build and the 27.2 SDK.
# Verify their actual targets, never ignore differences by method name alone.
PARENTS = {
    "AeroMTK": ("IO80211Controller", {133,134,240,241,268,269,270,306,325,326,327,328}),
    "AeroMTKInterface": ("IO80211InfraProtocol", {128,129,133,134,189,190,191,238,240,241,244,248,253,254,255}),
    "AeroMTKEther": ("IOEthernetInterface", set(range(313,319))),
}


def kernel_slot_reader(blob, symbols):
    magic, cpu, _, filetype, ncmds = struct.unpack_from("<5I", blob)
    if (magic, cpu, filetype) != (0xfeedfacf, 0x01000007, 0xc):
        raise ValueError("Expected x86_64 kernel collection")
    pos = 32
    segments = []
    for _ in range(ncmds):
        cmd, size = struct.unpack_from("<II", blob, pos)
        if size < 8 or pos + size > len(blob):
            raise ValueError("Invalid load command")
        if cmd == 0x19:
            if size < 72:
                raise ValueError("Truncated segment command")
            addr, _, off, length = struct.unpack_from("<4Q", blob, pos + 24)
            if off + length > len(blob):
                raise ValueError("Segment exceeds kernel collection")
            if length:
                segments.append((addr, off, length))
        pos += size
    base = min(addr for addr, _, _ in segments)

    def matches(parent, slot, name):
        tables = symbols.get(f"__ZTV{len(parent)}{parent}", set())
        targets = symbols.get(name, set())
        if len(tables) != 1 or len(targets) != 1:
            return False
        address = next(iter(tables)) + 16 + slot * 8
        for start, off, length in segments:
            delta = address - start
            if 0 <= delta <= length - 8:
                raw, = struct.unpack_from("<Q", blob, off + delta)
                # x86_64 kernel-cache fixup, level 0, 30-bit target offset.
                return (raw & 0x80000000c0000000) == 0 and base + (raw & 0x3fffffff) in targets
        return False
    return matches



def parse_ref_vtable(path, old_cls, new_cls):
    slots = {}
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split()
            idx = int(parts[0])
            sym = parts[-1]
            if sym == "<NULL/extern>":
                continue
            if idx in slots:
                raise ValueError(f"Duplicate reference slot {idx} in {path}")
            slots[idx] = sym
    return slots

def extract_macho_vtables(path):
    # Parse symbols and relocations for __DATA_CONST,__const or __DATA,__const
    syms_by_addr = {}
    addr_by_sym = {}
    for l in run([NM, "-n", path]).splitlines():
        parts = l.split()
        if len(parts) == 3 and parts[1] not in ("U", "u"):
            addr = int(parts[0], 16)
            syms_by_addr[addr] = parts[2]
            addr_by_sym[parts[2]] = addr

    # Parse sections via otool -l
    sec_info = {}
    cur_sec = None
    for l in run([OTOOL, "-l", path]).splitlines():
        l = l.strip()
        if l.startswith("sectname "):
            cur_sec = {"sectname": l.split()[1]}
        elif cur_sec is not None:
            if l.startswith("segname "): cur_sec["segname"] = l.split()[1]
            elif l.startswith("addr "): cur_sec["addr"] = int(l.split()[1], 16)
            elif l.startswith("size "): cur_sec["size"] = int(l.split()[1], 16)
            elif l.startswith("offset "): cur_sec["offset"] = int(l.split()[1])
            elif l.startswith("reloff "):
                sec_info[(cur_sec["segname"], cur_sec["sectname"])] = cur_sec
                cur_sec = None

    # Parse external relocations via otool -rv (MH_KEXT_BUNDLE uses VM addresses directly)
    relocs = {} # addr -> symname
    for l in run([OTOOL, "-rv", path]).splitlines():
        parts = l.split()
        if len(parts) >= 7 and re.match(r'^[0-9a-fA-F]{8,16}$', parts[0]):
            addr = int(parts[0], 16)
            if "True" in parts[2:5]:
                relocs[addr] = parts[-1]

    with open(path, "rb") as f:
        blob = f.read()

    def read_vtable(ztv_sym, count):
        base = addr_by_sym[ztv_sym] + 16 # skip offset-to-top + rtti
        # find section containing base
        sec = None
        for s in sec_info.values():
            if s["addr"] <= base < s["addr"] + s["size"]:
                sec = s
                break
        if sec is None or base + count * 8 > sec["addr"] + sec["size"]:
            raise ValueError(f"Invalid vtable range for {ztv_sym}")
        if any(base <= addr < base + count * 8 and name.startswith("__ZTV")
               for name, addr in addr_by_sym.items()):
            raise ValueError(f"Overlapping vtable range for {ztv_sym}")
        out = {}
        for i in range(count):
            a = base + i * 8
            if a in relocs:
                out[i] = relocs[a]
            else:
                foff = sec["offset"] + (a - sec["addr"])
                val = struct.unpack_from("<Q", blob, foff)[0]
                out[i] = syms_by_addr.get(val, f"<0x{val:x}>")
        return out

    return read_vtable

def norm_sym(sym, cls_a, cls_b):
    # Normalize local class name (e.g. RTW89Wifi -> CLASS, AeroMTK -> CLASS)
    s = sym.replace(f"{len(cls_a)}{cls_a}", "CLS").replace(f"{len(cls_b)}{cls_b}", "CLS")
    return s

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", type=Path, default=BIN)
    parser.add_argument("--references", type=Path, default=VTDIR)
    parser.add_argument("--prefix", type=str, default="AeroMTK",
                        help="Driver class prefix")
    parser.add_argument("--system-abi", action="store_true",
                        help="Check selected inherited slots against macOS 27.2 kernel targets")
    args = parser.parse_args()
    symbols = kernel_symbols()
    ok_sym = check_symbols(args.binary, symbols)
    read_vt = extract_macho_vtables(args.binary)
    matches = kernel_slot_reader(Path(KC).read_bytes(), symbols) if args.system_abi else None
    refs = args.references

    p = args.prefix
    c_main = p
    c_iface = f"{p}Interface"
    c_ether = f"{p}Ether"
    checks = [
        (f"__ZTV{len(c_main)}{c_main}", refs / "RTW89Wifi.vtable.txt", "RTW89Wifi", c_main, 465, "AeroMTK"),
        (f"__ZTV{len(c_iface)}{c_iface}", refs / "RTW89WifiInterface.vtable.txt", "RTW89WifiInterface", c_iface, 678, "AeroMTKInterface"),
        (f"__ZTV{len(c_ether)}{c_ether}", refs / "RTW89WifiEther.vtable.txt", "RTW89WifiEther", c_ether, 340, "AeroMTKEther"),
    ]
    all_ok = ok_sym
    for ztv, ref_path, ref_cls, our_cls, count, parent_key in checks:
        ref = parse_ref_vtable(ref_path, ref_cls, our_cls)
        ours = read_vt(ztv, count)
        if set(ref) != set(range(count)):
            raise ValueError(f"Incomplete or oversized reference: {ref_path}")
        diffs = []
        parent, slots = PARENTS[parent_key]
        for i in range(count):
            rs, osym = ref[i], ours[i]
            if matches and i in slots:
                if not matches(parent, i, osym):
                    diffs.append((i, f"{parent} kernel slot {i}", osym))
            elif norm_sym(rs, ref_cls, our_cls) != norm_sym(osym, ref_cls, our_cls):
                diffs.append((i, rs, osym))
        if matches:
            print(f"  {parent}: {len(slots)} kernel slots checked")
        print(f"[2] Vtable {our_cls} ({count} slots): {len(diffs)} diffs")
        for i, rs, osym in diffs[:20]:
            print(f"  slot {i:3d}: ref={rs}")
            print(f"            our={osym}")
        if diffs:
            all_ok = False

    if all_ok:
        mode = "kernel + reference" if matches else "RTW89 reference"
        print(f"VERIFY_PASS: {mode}, 0 missing imports, 0 slot mismatches")
        sys.exit(0)
    else:
        print("VERIFY_FAIL")
        sys.exit(1)

if __name__ == "__main__":
    main()
