"""Built-in sample modules, both valid sets and deliberately corrupt files."""

from __future__ import annotations

import os
import struct

from . import elf as E
from . import elfwriter as W

CODE = E.SHF_ALLOC | E.SHF_EXECINSTR
DATA = E.SHF_ALLOC | E.SHF_WRITE
RODATA = E.SHF_ALLOC


def _nop_text(n=16):
    return b"\x90" * n


def _valid_module_a():
    # module A: one strong global, one local, one weak, references a host
    # symbol via a 64-bit absolute relocation and a PC-relative call.
    text = bytearray(_nop_text(32))
    text[0:4] = b"\x55\x48\x89\xe5"
    text[24:28] = b"\xe8\x00\x00\x00\x00"[:4]
    text[28:32] = b"\xc3\x90\x90\x90"
    data = struct.pack("<Q", 0) + struct.pack("<i", 0) + b"A" * 8
    symbols = [
        W.SymbolDef("a_local", ".text", 0, 8, E.STB_LOCAL, 2),
        W.SymbolDef("a_strong", ".text", 4, 4, E.STB_GLOBAL, 2),
        W.SymbolDef("a_weak", ".data", 0, 8, E.STB_WEAK, 1),
        W.SymbolDef("a_ptr", ".data", 0, 8, E.STB_LOCAL, 1),
        W.SymbolDef("a_slot", ".data", 8, 4, E.STB_LOCAL, 1),
        W.SymbolDef("a_ro", ".rodata", 0, 4, E.STB_LOCAL, 1),
        W.SymbolDef("host_memcpy", "", 0, 0, E.STB_GLOBAL, 2),
        W.SymbolDef("a_external", "", 0, 0, E.STB_GLOBAL, 0),
    ]
    relocs = [
        W.RelocDef(".data", 0, "host_memcpy", E.R_X86_64_64, 0),
        W.RelocDef(".text", 24, "a_external", E.R_X86_64_PLT32, -4),
        W.RelocDef(".data", 8, "a_ro", E.R_X86_64_PC32, -4),
    ]
    return W.build(
        [
            W.SectionDef(".text", E.SHT_PROGBITS, CODE, bytes(text), align=16),
            W.SectionDef(".data", E.SHT_PROGBITS, DATA, data, align=8),
            W.SectionDef(".rodata", E.SHT_PROGBITS, RODATA, b"\xde\xad\xbe\xef", align=4),
        ],
        symbols,
        relocs,
    )


def _valid_module_b():
    # module B: defines the strong ``a_external`` that A references; also
    # defines a strong ``shared`` (module C defines the same name weak),
    # has a .bss SHT_NOBITS section and a PC-relative data reference.
    text = _nop_text(24)
    data = struct.pack("<i", 0) + b"B" * 12
    symbols = [
        W.SymbolDef("b_local", ".text", 0, 4, E.STB_LOCAL, 2),
        W.SymbolDef("a_external", ".text", 4, 8, E.STB_GLOBAL, 2),
        W.SymbolDef("shared", ".text", 16, 4, E.STB_GLOBAL, 2),
        W.SymbolDef("b_bss", ".bss", 0, 64, E.STB_GLOBAL, 1),
        W.SymbolDef("b_data", ".data", 0, 16, E.STB_LOCAL, 1),
    ]
    relocs = [
        W.RelocDef(".data", 0, "b_bss", E.R_X86_64_PC32, -4),
        W.RelocDef(".text", 8, "b_data", E.R_X86_64_PC32, -4),
    ]
    return W.build(
        [
            W.SectionDef(".text", E.SHT_PROGBITS, CODE, text, align=16),
            W.SectionDef(".data", E.SHT_PROGBITS, DATA, data, align=8),
            W.SectionDef(".bss", E.SHT_NOBITS, DATA, b"", size=64, align=16),
        ],
        symbols,
        relocs,
    )


def _valid_module_c():
    # module C: only weak definitions plus a PLT32 relocation, a reference
    # to A's strong symbol through a PC-relative relocation, and an
    # R_X86_64_32 against an absolute constant.
    text = _nop_text(16)
    data = struct.pack("<I", 0) + struct.pack("<I", 0)
    symbols = [
        W.SymbolDef("shared", ".text", 0, 4, E.STB_WEAK, 2),
        W.SymbolDef("c_only_weak", ".text", 8, 4, E.STB_WEAK, 2),
        W.SymbolDef("c_data", ".data", 0, 8, E.STB_LOCAL, 1),
        W.SymbolDef("c_abs", "<abs>", 0x1234, 0, E.STB_LOCAL, 0),
        W.SymbolDef("a_strong", "", 0, 0, E.STB_GLOBAL, 2),
    ]
    relocs = [
        W.RelocDef(".text", 4, "c_data", E.R_X86_64_PLT32, -4),
        W.RelocDef(".data", 0, "a_strong", E.R_X86_64_PC32, -4),
        W.RelocDef(".data", 4, "c_abs", E.R_X86_64_32, 0),
    ]
    return W.build(
        [
            W.SectionDef(".text", E.SHT_PROGBITS, CODE, text, align=16),
            W.SectionDef(".data", E.SHT_PROGBITS, DATA, data, align=8),
        ],
        symbols,
        relocs,
    )


def _big_module(size=32 * 1024 * 1024):
    """A 32 MiB SHT_PROGBITS section used by the RSS regression check."""
    text = bytearray(_nop_text(64))
    text[8:12] = b"\xc7\x05\x00\x00\x00\x00"[:4]
    data = struct.pack("<i", 0) + bytes((i * 131 + 7) & 0xFF for i in range(65536))
    data = (data + data * (size // len(data) + 1))[:size]
    symbols = [
        W.SymbolDef("big_data", ".big", 0, size, E.STB_GLOBAL, 1),
        W.SymbolDef("big_entry", ".text", 0, 16, E.STB_GLOBAL, 2),
    ]
    relocs = [W.RelocDef(".text", 8, "big_data", E.R_X86_64_PC32, -4)]
    return W.build(
        [
            W.SectionDef(".text", E.SHT_PROGBITS, CODE, bytes(text), align=16),
            W.SectionDef(".big", E.SHT_PROGBITS, DATA, data, align=64),
        ],
        symbols,
        relocs,
    )


def _bad_magic():
    raw = bytearray(_valid_module_a())
    raw[0:4] = b"\x00ELF"
    return bytes(raw)


def _bad_section_type():
    # change .rodata to an allocated type that may not be placed (SHT_NOTE)
    raw = bytearray(_valid_module_a())
    off = _find_shdr_offset(raw, ".rodata")
    struct.pack_into("<I", raw, off + 4, E.SHT_NOTE)
    return bytes(raw)


def _bad_shdr_oob():
    raw = bytearray(_valid_module_a())
    # point the section header table past EOF
    shoff = struct.unpack_from("<Q", raw, 40)[0]
    struct.pack_into("<Q", raw, 40, len(raw) + 4096)
    return bytes(raw)


def _bad_strtab():
    raw = bytearray(_valid_module_a())
    # find .strtab, clear its last byte (trailing NUL)
    off = _find_shdr_offset(raw, ".strtab")
    sec_off = struct.unpack_from("<Q", raw, off + 24)[0]
    sec_size = struct.unpack_from("<Q", raw, off + 32)[0]
    raw[sec_off + sec_size - 1] = ord("X")
    return bytes(raw)


def _bad_symbol_index():
    raw = bytearray(_valid_module_a())
    # corrupt a symbol's st_shndx to a bogus section index
    off = _find_shdr_offset(raw, ".symtab")
    sec_off = struct.unpack_from("<Q", raw, off + 24)[0]
    # second entry (index 1), st_shndx at +6
    struct.pack_into("<H", raw, sec_off + E.SYM_SIZE + 6, 200)
    return bytes(raw)


def _bad_reloc_range():
    raw = bytearray(_valid_module_a())
    off = _find_shdr_offset(raw, ".rela.text")
    sec_off = struct.unpack_from("<Q", raw, off + 24)[0]
    # first relocation r_offset -> far past .text
    struct.pack_into("<Q", raw, sec_off, 0x100000)
    return bytes(raw)


def _bad_truncated():
    raw = _valid_module_a()
    return raw[: len(raw) // 2]


def _find_shdr_offset(raw, name):
    shstrndx = struct.unpack_from("<H", raw, 62)[0]
    shoff = struct.unpack_from("<Q", raw, 40)[0]
    shnum = struct.unpack_from("<H", raw, 60)[0]
    shstr_off = struct.unpack_from("<Q", raw, shoff + shstrndx * 64 + 24)[0]
    for i in range(shnum):
        base = shoff + i * 64
        n = struct.unpack_from("<I", raw, base)[0]
        end = raw.index(b"\x00", shstr_off + n)
        if raw[shstr_off + n : end].decode() == name:
            return base
    raise KeyError(name)


def _module_overflow():
    """R_X86_64_32S to a placed symbol: overflows in the host code window."""
    text = _nop_text(16)
    data = struct.pack("<i", 0)
    symbols = [
        W.SymbolDef("ovf_fn", ".text", 0, 8, E.STB_LOCAL, 2),
        W.SymbolDef("ovf_slot", ".data", 0, 4, E.STB_LOCAL, 1),
    ]
    relocs = [W.RelocDef(".data", 0, "ovf_fn", E.R_X86_64_32S, 0)]
    return W.build(
        [
            W.SectionDef(".text", E.SHT_PROGBITS, CODE, text, align=16),
            W.SectionDef(".data", E.SHT_PROGBITS, DATA, data, align=4),
        ],
        symbols,
        relocs,
    )


def _module_out_of_window():
    """R_X86_64_64 whose addend pushes the relocated address out of the host."""
    text = _nop_text(16)
    data = struct.pack("<Q", 0)
    symbols = [
        W.SymbolDef("oow_fn", ".text", 0, 8, E.STB_GLOBAL, 2),
        W.SymbolDef("oow_slot", ".data", 0, 8, E.STB_LOCAL, 1),
    ]
    relocs = [W.RelocDef(".data", 0, "oow_fn", E.R_X86_64_64, 0x4000000000000000)]
    return W.build(
        [
            W.SectionDef(".text", E.SHT_PROGBITS, CODE, text, align=16),
            W.SectionDef(".data", E.SHT_PROGBITS, DATA, data, align=8),
        ],
        symbols,
        relocs,
    )


def _module_dup_shared():
    """Strong ``shared``; selecting it together with module_b is rejected."""
    text = _nop_text(16)
    symbols = [W.SymbolDef("shared", ".text", 0, 8, E.STB_GLOBAL, 2)]
    return W.build(
        [W.SectionDef(".text", E.SHT_PROGBITS, CODE, text, align=16)],
        symbols,
        [],
    )


def _module_weak1():
    text = _nop_text(16)
    symbols = [
        W.SymbolDef("dup_weak", ".text", 0, 4, E.STB_WEAK, 2),
        W.SymbolDef("weak1_local", ".data", 0, 8, E.STB_LOCAL, 1),
    ]
    return W.build(
        [
            W.SectionDef(".text", E.SHT_PROGBITS, CODE, text, align=16),
            W.SectionDef(".data", E.SHT_PROGBITS, DATA, b"w1" * 4, align=8),
        ],
        symbols,
        [],
    )


def _module_weak2():
    text = _nop_text(16)
    symbols = [
        W.SymbolDef("dup_weak", ".text", 0, 4, E.STB_WEAK, 2),
        W.SymbolDef("weak2_local", ".data", 0, 8, E.STB_LOCAL, 1),
    ]
    return W.build(
        [
            W.SectionDef(".text", E.SHT_PROGBITS, CODE, text, align=16),
            W.SectionDef(".data", E.SHT_PROGBITS, DATA, b"w2" * 4, align=8),
        ],
        symbols,
        [],
    )


SAMPLES = [
    {
        "id": "valid-a",
        "name": "module_a.o",
        "build": _valid_module_a,
        "valid": True,
        "description": "strong/local/weak symbols, host 64-bit relocation, cross-section 32-bit",
    },
    {
        "id": "valid-b",
        "name": "module_b.o",
        "build": _valid_module_b,
        "valid": True,
        "description": "defines a_external for A, strong shared, .bss NOBITS",
    },
    {
        "id": "valid-c",
        "name": "module_c.o",
        "build": _valid_module_c,
        "valid": True,
        "description": "weak-only module, PLT32 relocation",
    },
    {
        "id": "bad-magic",
        "name": "bad_magic.o",
        "build": _bad_magic,
        "valid": False,
        "expect": "bad_elf_magic",
        "description": "corrupt ELF magic",
    },
    {
        "id": "bad-section-type",
        "name": "bad_section_type.o",
        "build": _bad_section_type,
        "valid": False,
        "expect": "allocated section type",
        "description": "allocated SHT_NOTE section (not PROGBITS/NOBITS)",
    },
    {
        "id": "bad-shdr-oob",
        "name": "bad_shdr_oob.o",
        "build": _bad_shdr_oob,
        "valid": False,
        "expect": "section header table out of bounds",
        "description": "section header table points past EOF",
    },
    {
        "id": "bad-strtab",
        "name": "bad_strtab.o",
        "build": _bad_strtab,
        "valid": False,
        "expect": "trailing NUL",
        "description": "string table missing its trailing NUL",
    },
    {
        "id": "bad-symbol-index",
        "name": "bad_symbol_index.o",
        "build": _bad_symbol_index,
        "valid": False,
        "expect": "section index",
        "description": "symbol references a nonexistent section",
    },
    {
        "id": "bad-reloc-range",
        "name": "bad_reloc_range.o",
        "build": _bad_reloc_range,
        "valid": False,
        "expect": "out of target section",
        "description": "relocation offset beyond the target section",
    },
    {
        "id": "bad-truncated",
        "name": "bad_truncated.o",
        "build": _bad_truncated,
        "valid": False,
        "expect": "truncated",
        "description": "file cut in half",
    },
    {
        "id": "overflow",
        "name": "module_overflow.o",
        "build": _module_overflow,
        "valid": True,
        "expect": "overflow32",
        "description": "R_X86_64_32S to code-window symbol (32-bit overflow)",
    },
    {
        "id": "out-of-window",
        "name": "module_out_of_window.o",
        "build": _module_out_of_window,
        "valid": True,
        "expect": "out_of_window",
        "description": "R_X86_64_64 with huge addend (relocated address outside host)",
    },
    {
        "id": "dup-strong",
        "name": "module_dup_shared.o",
        "build": _module_dup_shared,
        "valid": True,
        "expect": "symbol_conflict",
        "description": "strong 'shared' that collides with module_b.o",
    },
    {
        "id": "weak-1",
        "name": "module_weak1.o",
        "build": _module_weak1,
        "valid": True,
        "description": "weak 'dup_weak' (first module wins)",
    },
    {
        "id": "weak-2",
        "name": "module_weak2.o",
        "build": _module_weak2,
        "valid": True,
        "description": "weak 'dup_weak' (second module loses to the first)",
    },
]

_BIG = {"id": "big", "name": "module_big.o", "build": _big_module, "valid": True,
        "description": "32 MiB data section for streaming/RSS checks"}


def build_samples(directory):
    os.makedirs(directory, exist_ok=True)
    out = []
    for spec in SAMPLES + [_BIG]:
        path = os.path.join(directory, spec["name"])
        if not os.path.exists(path):
            data = spec["build"]()
            with open(path, "wb") as fh:
                fh.write(data)
                if spec["id"] == "bad-truncated":
                    fh.truncate(len(data) // 2)
        info = dict(spec)
        info["path"] = path
        info.pop("build", None)
        out.append(info)
    return out
