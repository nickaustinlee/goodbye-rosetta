"""Unit tests for pure-Python Mach-O header parsing and classification."""

from __future__ import annotations

import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from mac_migration_buddy.macho import (  # noqa: E402
    FAT_MAGIC,
    FAT_MAGIC_64,
    MH_CIGAM_64,
    MH_MAGIC,
    MH_MAGIC_64,
    classify_archs,
    inspect_macho_archs,
    is_intel_problem,
)


def make_thin_macho(magic: int, cputype: int, little_endian: bool = True) -> bytes:
    endian = "<" if little_endian else ">"
    if little_endian:
        # magic constant is stored big-endian representation in macho.py; pack raw bytes
        magic_bytes = struct.pack(">I", magic)
    else:
        magic_bytes = struct.pack(">I", magic)
    return magic_bytes + struct.pack(endian + "IIII", cputype, 0, 2, 0) + b"\x00" * 32


def make_fat32_macho(cputypes: list[int]) -> bytes:
    nfat = len(cputypes)
    header = struct.pack(">II", FAT_MAGIC, nfat)
    entries = bytearray()
    offset = 8 + nfat * 20
    for ct in cputypes:
        entries += struct.pack(">IIIII", ct, 0, offset, 16, 12)
        offset += 16
    payload = b"\x00" * (nfat * 16)
    return header + bytes(entries) + payload


def make_fat64_macho(cputypes: list[int]) -> bytes:
    nfat = len(cputypes)
    header = struct.pack(">II", FAT_MAGIC_64, nfat)
    entries = bytearray()
    offset = 8 + nfat * 32
    for ct in cputypes:
        entries += struct.pack(">IIQQII", ct, 0, offset, 16, 12, 0)
        offset += 16
    payload = b"\x00" * (nfat * 16)
    return header + bytes(entries) + payload


class TestMachO(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_thin_arm64(self) -> None:
        p = self.root / "arm64_bin"
        p.write_bytes(make_thin_macho(MH_CIGAM_64, 0x0100000C, little_endian=True))
        archs = inspect_macho_archs(p)
        self.assertEqual(archs, {"arm64"})
        self.assertEqual(classify_archs(archs), "apple_silicon")
        self.assertFalse(is_intel_problem("apple_silicon"))

    def test_thin_x86_64(self) -> None:
        p = self.root / "x86_bin"
        p.write_bytes(make_thin_macho(MH_CIGAM_64, 0x01000007, little_endian=True))
        archs = inspect_macho_archs(p)
        self.assertEqual(archs, {"x86_64"})
        self.assertEqual(classify_archs(archs), "intel_only")
        self.assertTrue(is_intel_problem("intel_only"))

    def test_thin_ppc_big_endian(self) -> None:
        p = self.root / "ppc_bin"
        p.write_bytes(make_thin_macho(MH_MAGIC, 18, little_endian=False))
        archs = inspect_macho_archs(p)
        self.assertEqual(archs, {"ppc"})
        self.assertEqual(classify_archs(archs), "legacy_32bit")
        self.assertTrue(is_intel_problem("legacy_32bit"))

    def test_universal_fat32(self) -> None:
        p = self.root / "uni32"
        p.write_bytes(make_fat32_macho([0x01000007, 0x0100000C]))
        archs = inspect_macho_archs(p)
        self.assertEqual(archs, {"x86_64", "arm64"})
        self.assertEqual(classify_archs(archs), "universal")
        self.assertFalse(is_intel_problem("universal"))

    def test_universal_fat64(self) -> None:
        p = self.root / "uni64"
        p.write_bytes(make_fat64_macho([0x01000007, 0x0100000C]))
        archs = inspect_macho_archs(p)
        self.assertEqual(archs, {"x86_64", "arm64"})
        self.assertEqual(classify_archs(archs), "universal")

    def test_java_class_not_confused_with_fat_macho(self) -> None:
        # Java .class files start with 0xCAFEBABE followed by minor=0, major=65 (JDK 21)
        p = self.root / "Hello.class"
        p.write_bytes(struct.pack(">IHH", 0xCAFEBABE, 0, 65) + b"\x00" * 64)
        self.assertIsNone(inspect_macho_archs(p))
        self.assertEqual(classify_archs(None), "non_macho")

    def test_shell_script_is_non_macho(self) -> None:
        p = self.root / "script.sh"
        p.write_text("#!/bin/bash\necho hi\n", encoding="utf-8")
        self.assertIsNone(inspect_macho_archs(p))


if __name__ == "__main__":
    unittest.main()
