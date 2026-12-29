"""Pure-Python Mach-O binary header inspection for macOS architecture detection.

Directly parses Mach-O thin (32/64-bit) and Universal/fat (32/64-bit) headers
without spawning external tools like `file` or `lipo`, making large scans fast
and avoiding Xcode Command Line Tools requirements.
"""

from __future__ import annotations

import struct

from .utils import scan_warning
from pathlib import Path
from typing import Optional, Set

# Fat / Universal Mach-O magic numbers (big-endian representation)
FAT_MAGIC = 0xCAFEBABE
FAT_CIGAM = 0xBEBAFECA
FAT_MAGIC_64 = 0xCAFEBABF
FAT_CIGAM_64 = 0xBFBAFECA

# Thin Mach-O magic numbers (big-endian representation)
MH_MAGIC = 0xFEEDFACE
MH_CIGAM = 0xCEFAEDFE
MH_MAGIC_64 = 0xFEEDFACF
MH_CIGAM_64 = 0xCFFAEDFE

# mach/machine.h CPU_TYPE constants
CPU_TYPES = {
    7: "i386",
    0x01000007: "x86_64",
    12: "arm",
    0x0100000C: "arm64",
    0x0200000C: "arm64_32",
    18: "ppc",
    0x01000012: "ppc64",
}

MAX_FAT_ARCHS = 20


def inspect_macho_archs(path: Path) -> Optional[Set[str]]:
    """Return the set of CPU architectures in a Mach-O file, or None if not Mach-O."""
    try:
        real = path.resolve()
        if not real.is_file():
            return None
        size = real.stat().st_size
        if size < 16:
            return None
        with real.open("rb") as f:
            head = f.read(8)
            if len(head) < 8:
                return None
            magic_be = struct.unpack(">I", head[:4])[0]

            # Fat (Universal) Mach-O binary (32-bit offsets)
            if magic_be in (FAT_MAGIC, FAT_CIGAM):
                endian = ">" if magic_be == FAT_MAGIC else "<"
                nfat = struct.unpack(endian + "I", head[4:8])[0]
                # Guard against Java .class files (also 0xCAFEBABE, major version >= 45)
                if not (1 <= nfat <= MAX_FAT_ARCHS):
                    return None
                raw = f.read(nfat * 20)
                if len(raw) < nfat * 20:
                    return None
                archs: Set[str] = set()
                for i in range(nfat):
                    cputype, _sub, offset, arch_size, _align = struct.unpack_from(
                        endian + "IIIII", raw, i * 20
                    )
                    if cputype not in CPU_TYPES or offset + arch_size > size:
                        return None
                    archs.add(CPU_TYPES[cputype])
                return archs or None

            # Fat (Universal) Mach-O binary (64-bit offsets)
            if magic_be in (FAT_MAGIC_64, FAT_CIGAM_64):
                endian = ">" if magic_be == FAT_MAGIC_64 else "<"
                nfat = struct.unpack(endian + "I", head[4:8])[0]
                if not (1 <= nfat <= MAX_FAT_ARCHS):
                    return None
                raw = f.read(nfat * 32)
                if len(raw) < nfat * 32:
                    return None
                archs = set()
                for i in range(nfat):
                    cputype, _sub, offset, arch_size, _align, _res = struct.unpack_from(
                        endian + "IIQQII", raw, i * 32
                    )
                    if cputype not in CPU_TYPES or offset + arch_size > size:
                        return None
                    archs.add(CPU_TYPES[cputype])
                return archs or None

            # Thin Mach-O binary
            if magic_be in (MH_MAGIC, MH_MAGIC_64):
                cputype = struct.unpack(">I", head[4:8])[0]
                return {CPU_TYPES[cputype]} if cputype in CPU_TYPES else None
            if magic_be in (MH_CIGAM, MH_CIGAM_64):
                cputype = struct.unpack("<I", head[4:8])[0]
                return {CPU_TYPES[cputype]} if cputype in CPU_TYPES else None

    except FileNotFoundError:
        return None
    except (OSError, struct.error, RuntimeError):
        scan_warning(path, "Cannot inspect executable")
        return None
    return None


def classify_archs(archs: Optional[Set[str]]) -> str:
    """Classify a set of Mach-O architectures into a migration readiness status."""
    if not archs:
        return "non_macho"
    has_arm = "arm64" in archs or "arm64_32" in archs
    has_x86_64 = "x86_64" in archs
    if has_arm and has_x86_64:
        return "universal"
    if has_arm:
        return "apple_silicon"
    if has_x86_64:
        return "intel_only"
    return "legacy_32bit"


def is_intel_problem(status: str) -> bool:
    """Return True if a binary status requires Rosetta 2 or is already obsolete."""
    return status in ("intel_only", "legacy_32bit")
