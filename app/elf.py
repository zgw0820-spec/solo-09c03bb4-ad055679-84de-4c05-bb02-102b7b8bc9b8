"""Streaming ELF64 (x86-64, little endian, ET_REL) reader and validator.

Only metadata (headers, symbols, relocations) is held in memory.  Section
contents are always read from disk in small chunks so that packing a module
with a very large section does not blow up the process RSS.
"""

from __future__ import annotations

import os
import struct
from dataclasses import dataclass, field

ELF_MAGIC = b"\x7fELF"
ET_REL = 1
EM_X86_64 = 62

SHT_NULL = 0
SHT_PROGBITS = 1
SHT_SYMTAB = 2
SHT_STRTAB = 3
SHT_RELA = 4
SHT_NOBITS = 8
SHT_NOTE = 7

SHF_WRITE = 0x1
SHF_ALLOC = 0x2
SHF_EXECINSTR = 0x4

SHN_UNDEF = 0
SHN_ABS = 0xFFF1
SHN_COMMON = 0xFFF2

STB_LOCAL = 0
STB_GLOBAL = 1
STB_WEAK = 2

R_X86_64_NONE = 0
R_X86_64_64 = 1
R_X86_64_PC32 = 2
R_X86_64_PLT32 = 4
R_X86_64_32 = 10
R_X86_64_32S = 11

SUPPORTED_RELOCS = {
    R_X86_64_NONE: 0,
    R_X86_64_64: 8,
    R_X86_64_PC32: 4,
    R_X86_64_PLT32: 4,
    R_X86_64_32: 4,
    R_X86_64_32S: 4,
}

EHDR_SIZE = 64
SHDR_SIZE = 64
SYM_SIZE = 24
RELA_SIZE = 24

CHUNK = 256 * 1024


class PackError(Exception):
    """A validation / packing violation.

    offset is a byte offset in the offending module file (or None when the
    violation is not tied to one byte position).
    """

    def __init__(self, reason, offset=None, module=None, symbol=None, kind="error"):
        super().__init__(reason)
        self.reason = reason
        self.offset = offset
        self.module = module
        self.symbol = symbol
        self.kind = kind

    def as_dict(self):
        return {
            "reason": self.reason,
            "offset": self.offset,
            "offset_hex": None if self.offset is None else "0x%x" % self.offset,
            "module": self.module,
            "symbol": self.symbol,
            "kind": self.kind,
        }


@dataclass(slots=True)
class Section:
    index: int
    name: str
    type: int
    flags: int
    addr: int
    offset: int
    size: int
    link: int
    info: int
    align: int
    entsize: int
    header_offset: int

    @property
    def alloc(self) -> bool:
        return bool(self.flags & SHF_ALLOC)

    @property
    def writable(self) -> bool:
        return bool(self.flags & SHF_WRITE)

    @property
    def is_nobits(self) -> bool:
        return self.type == SHT_NOBITS

    @property
    def is_content(self) -> bool:
        return self.alloc and self.type in (SHT_PROGBITS, SHT_NOBITS)


@dataclass(slots=True)
class Symbol:
    index: int
    name: str
    name_offset: int
    entry_offset: int
    bind: int
    type: int
    shndx: int
    value: int
    size: int

    @property
    def defined(self) -> bool:
        return self.shndx != SHN_UNDEF

    @property
    def is_abs(self) -> bool:
        return self.shndx == SHN_ABS


@dataclass(slots=True)
class Reloc:
    entry_offset: int
    r_offset: int
    sym_index: int
    r_type: int
    addend: int
    section_index: int  # the SHT_RELA section holding this entry


@dataclass(slots=True)
class RelocSection:
    section_index: int
    target_index: int
    symbol_index: int
    relocs: list = field(default_factory=list)


@dataclass(slots=True)
class Module:
    module_id: str
    name: str
    path: str
    size: int
    sections: list
    symbols: list
    reloc_sections: list
    symtab_index: int
    symtab: Section
    plan: dict | None = None

    def section(self, index: int) -> Section:
        return self.sections[index]

    def open(self):
        return os.open(self.path, os.O_RDONLY)


class Reader:
    def __init__(self, path: str, module: str | None = None):
        self.path = path
        self.fd = os.open(path, os.O_RDONLY)
        self.size = os.fstat(self.fd).st_size
        self.module = module

    def close(self):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def read_at(self, offset: int, length: int) -> bytes:
        if offset < 0 or length < 0 or offset + length > self.size:
            raise PackError(
                "read past end of file (file size %d)" % self.size,
                offset=offset,
                module=self.module,
            )
        if length == 0:
            return b""
        data = os.pread(self.fd, length, offset)
        if len(data) != length:
            raise PackError(
                "short read at end of file (wanted %d bytes, got %d)"
                % (length, len(data)),
                offset=offset,
                module=self.module,
            )
        return data

    def iter_range(self, offset: int, length: int, chunk: int = CHUNK):
        pos = offset
        left = length
        while left > 0:
            n = chunk if left > chunk else left
            data = self.read_at(pos, n)
            yield pos, data
            pos += n
            left -= n


def _u16(data, off):
    return struct.unpack_from("<H", data, off)[0]


def _u32(data, off):
    return struct.unpack_from("<I", data, off)[0]


def _u64(data, off):
    return struct.unpack_from("<Q", data, off)[0]


def parse_ehdr(r: Reader) -> dict:
    if r.size < EHDR_SIZE:
        raise PackError(
            "file truncated: ELF header needs 64 bytes, file has %d" % r.size,
            offset=0,
            module=r.module,
        )
    data = r.read_at(0, EHDR_SIZE)
    ident = data[:16]
    if ident[:4] != ELF_MAGIC:
        raise PackError("bad ELF magic %r" % ident[:4], offset=0, module=r.module)
    if ident[4] != 2:
        raise PackError(
            "not a 64-bit ELF (EI_CLASS=%d)" % ident[4], offset=4, module=r.module
        )
    if ident[5] != 1:
        raise PackError(
            "not a little-endian ELF (EI_DATA=%d)" % ident[5], offset=5, module=r.module
        )
    if ident[6] != 1:
        raise PackError(
            "unsupported ELF version %d" % ident[6], offset=6, module=r.module
        )
    e_type = _u16(data, 16)
    e_machine = _u16(data, 18)
    e_version = _u32(data, 20)
    e_shoff = _u64(data, 40)
    e_ehsize = _u16(data, 52)
    e_shentsize = _u16(data, 58)
    e_shnum = _u16(data, 60)
    e_shstrndx = _u16(data, 62)
    if e_type != ET_REL:
        raise PackError(
            "not a relocatable object (e_type=%d, expected ET_REL)" % e_type,
            offset=16,
            module=r.module,
        )
    if e_machine != EM_X86_64:
        raise PackError(
            "not an x86-64 object (e_machine=%d)" % e_machine,
            offset=18,
            module=r.module,
        )
    if e_version != 1:
        raise PackError("bad ELF version %d" % e_version, offset=20, module=r.module)
    if e_ehsize != EHDR_SIZE:
        raise PackError(
            "bad e_ehsize %d (expected 64)" % e_ehsize, offset=52, module=r.module
        )
    if e_shentsize != SHDR_SIZE:
        raise PackError(
            "bad section header entry size %d (expected 64)" % e_shentsize,
            offset=58,
            module=r.module,
        )
    if e_shnum == 0:
        raise PackError(
            "no section headers (extended numbering unsupported)",
            offset=60,
            module=r.module,
        )
    if e_shstrndx == 0xFFFF or e_shstrndx >= e_shnum:
        raise PackError(
            "section name string table index %d out of range (shnum=%d)"
            % (e_shstrndx, e_shnum),
            offset=62,
            module=r.module,
        )
    if e_shoff < EHDR_SIZE:
        raise PackError(
            "section header table overlaps ELF header",
            offset=40,
            module=r.module,
        )
    table_end = e_shoff + e_shnum * SHDR_SIZE
    if table_end > r.size:
        raise PackError(
            "section header table out of bounds: end=0x%x, file size=0x%x"
            % (table_end, r.size),
            offset=40,
            module=r.module,
        )
    return {
        "shoff": e_shoff,
        "shnum": e_shnum,
        "shstrndx": e_shstrndx,
    }


def parse_shdrs(r: Reader, ehdr: dict) -> list:
    raw = r.read_at(ehdr["shoff"], ehdr["shnum"] * SHDR_SIZE)
    sections = []
    for i in range(ehdr["shnum"]):
        base = i * SHDR_SIZE
        sh_name = _u32(raw, base)
        sh_type = _u32(raw, base + 4)
        sh_flags = _u64(raw, base + 8)
        sh_addr = _u64(raw, base + 16)
        sh_offset = _u64(raw, base + 24)
        sh_size = _u64(raw, base + 32)
        sh_link = _u32(raw, base + 40)
        sh_info = _u32(raw, base + 44)
        sh_addralign = _u64(raw, base + 48)
        sh_entsize = _u64(raw, base + 56)
        sections.append(
            Section(
                index=i,
                name="",
                type=sh_type,
                flags=sh_flags,
                addr=sh_addr,
                offset=sh_offset,
                size=sh_size,
                link=sh_link,
                info=sh_info,
                align=sh_addralign,
                entsize=sh_entsize,
                header_offset=ehdr["shoff"] + base,
            )
        )
    return sections


def _strtab_name(r: Reader, strtab: Section, offset: int, what: str, owner=None):
    if offset >= strtab.size:
        raise PackError(
            "%s string offset 0x%x outside string table (size 0x%x)"
            % (what, offset, strtab.size),
            offset=strtab.header_offset,
            module=r.module,
        )
    limit = strtab.size - offset
    pos = strtab.offset + offset
    out = bytearray()
    while len(out) < limit:
        take = min(CHUNK, limit - len(out))
        chunk = r.read_at(pos, take)
        nul = chunk.find(b"\x00")
        if nul >= 0:
            out += chunk[:nul]
            break
        out += chunk
        pos += take
        if len(out) > 1024 * 1024:
            raise PackError(
                "%s name longer than 1 MiB (no NUL terminator)" % what,
                offset=strtab.header_offset,
                module=r.module,
            )
    else:
        raise PackError(
            "%s name at string offset 0x%x is not NUL terminated" % (what, offset),
            offset=strtab.header_offset,
            module=r.module,
        )
    try:
        return out.decode("utf-8")
    except UnicodeDecodeError:
        return out.decode("utf-8", "replace")


def _validate_strtab(r: Reader, sec: Section, what: str):
    if sec.type != SHT_STRTAB:
        raise PackError(
            "%s section %d is not SHT_STRTAB (type=%d)" % (what, sec.index, sec.type),
            offset=sec.header_offset + 4,
            module=r.module,
        )
    if sec.size == 0:
        raise PackError(
            "%s string table is empty (missing trailing NUL)" % what,
            offset=sec.header_offset + 32,
            module=r.module,
        )
    if sec.offset + sec.size > r.size:
        raise PackError(
            "%s string table out of bounds: end=0x%x, file size=0x%x"
            % (what, sec.offset + sec.size, r.size),
            offset=sec.header_offset + 24,
            module=r.module,
        )
    last = r.read_at(sec.offset + sec.size - 1, 1)[0]
    if last != 0:
        raise PackError(
            "%s string table is missing its trailing NUL byte" % what,
            offset=sec.offset + sec.size - 1,
            module=r.module,
        )


def validate_sections(r: Reader, sections: list, shstrndx: int):
    shstr = sections[shstrndx]
    _validate_strtab(r, shstr, "section name")
    for sec in sections:
        if sec.index == 0:
            continue
        sh_name = _u32(r.read_at(sec.header_offset, 4), 0)
        sec.name = _strtab_name(r, shstr, sh_name, "section name")
    for sec in sections:
        if sec.index == 0:
            continue
        if sec.align not in (0, 1) and (sec.align & (sec.align - 1)):
            raise PackError(
                "section %r alignment %d is not a power of two"
                % (sec.name, sec.align),
                offset=sec.header_offset + 48,
                module=r.module,
            )
        if sec.type == SHT_NOBITS:
            # sh_offset for NOBITS is only a conceptual location; many real
            # linkers point it at the end of the file or at the section's
            # virtual address.  Only the size has to be sane.
            if sec.size > (1 << 63):
                raise PackError(
                    "SHT_NOBITS section %r has unreasonable size 0x%x"
                    % (sec.name, sec.size),
                    offset=sec.header_offset + 32,
                    module=r.module,
                )
        else:
            if sec.type != SHT_NULL and sec.offset + sec.size > r.size:
                raise PackError(
                    "section %r table out of bounds: offset=0x%x size=0x%x, file size=0x%x"
                    % (sec.name, sec.offset, sec.size, r.size),
                    offset=sec.header_offset + 24,
                    module=r.module,
                )
        if sec.alloc and sec.type not in (SHT_PROGBITS, SHT_NOBITS):
            raise PackError(
                "allocated section %r has unsupported type %d "
                "(only SHT_PROGBITS / SHT_NOBITS may be placed)"
                % (sec.name, sec.type),
                offset=sec.header_offset + 4,
                module=r.module,
            )
        if (sec.type == SHT_SYMTAB or sec.type == SHT_RELA) and sec.entsize == 0:
            raise PackError(
                "section %r has zero entry size" % sec.name,
                offset=sec.header_offset + 56,
                module=r.module,
            )


def parse_symtab(r: Reader, sections: list, symtab: Section, strtab: Section):
    if symtab.type != SHT_SYMTAB:
        raise PackError(
            "section %r is not SHT_SYMTAB" % symtab.name,
            offset=symtab.header_offset + 4,
            module=r.module,
        )
    if symtab.entsize != SYM_SIZE:
        raise PackError(
            "symbol table %r entry size %d (expected 24)"
            % (symtab.name, symtab.entsize),
            offset=symtab.header_offset + 56,
            module=r.module,
        )
    if symtab.size % SYM_SIZE:
        raise PackError(
            "symbol table %r size 0x%x is not a multiple of 24"
            % (symtab.name, symtab.size),
            offset=symtab.header_offset + 32,
            module=r.module,
        )
    if symtab.link >= len(sections) or symtab.link != strtab.index:
        raise PackError(
            "symbol table %r string table link %d mismatch"
            % (symtab.name, symtab.link),
            offset=symtab.header_offset + 40,
            module=r.module,
        )
    _validate_strtab(r, strtab, "symbol")
    count = symtab.size // SYM_SIZE
    raw = r.read_at(symtab.offset, symtab.size) if symtab.size else b""
    symbols = []
    for i in range(count):
        base = i * SYM_SIZE
        st_name = _u32(raw, base)
        st_info = raw[base + 4]
        st_other = raw[base + 5]
        st_shndx = _u16(raw, base + 6)
        st_value = _u64(raw, base + 8)
        st_size = _u64(raw, base + 16)
        entry_offset = symtab.offset + base
        bind = st_info >> 4
        stype = st_info & 0xF
        if bind not in (STB_LOCAL, STB_GLOBAL, STB_WEAK):
            raise PackError(
                "symbol %d in %r has unsupported binding %d"
                % (i, symtab.name, bind),
                offset=entry_offset + 4,
                module=r.module,
            )
        name = ""
        if i != 0:
            name = _strtab_name(r, strtab, st_name, "symbol")
        elif st_name != 0:
            name = _strtab_name(r, strtab, st_name, "symbol")
        if st_shndx == SHN_COMMON:
            raise PackError(
                "symbol %r uses SHN_COMMON which is not supported" % (name or "#%d" % i),
                offset=entry_offset + 6,
                module=r.module,
                symbol=name or None,
            )
        if st_shndx != SHN_UNDEF and st_shndx != SHN_ABS:
            if st_shndx >= len(sections):
                raise PackError(
                    "symbol %r section index %d out of range (shnum=%d)"
                    % (name or "#%d" % i, st_shndx, len(sections)),
                    offset=entry_offset + 6,
                    module=r.module,
                    symbol=name or None,
                )
            target = sections[st_shndx]
            if target.type == SHT_NULL:
                raise PackError(
                    "symbol %r references the null section" % (name or "#%d" % i),
                    offset=entry_offset + 6,
                    module=r.module,
                    symbol=name or None,
                )
            if st_value > target.size or (
                st_size and st_value + st_size > target.size
            ):
                raise PackError(
                    "symbol %r value 0x%x size 0x%x exceeds section %r size 0x%x"
                    % (name or "#%d" % i, st_value, st_size, target.name, target.size),
                    offset=entry_offset + 8,
                    module=r.module,
                    symbol=name or None,
                )
        symbols.append(
            Symbol(
                index=i,
                name=name,
                name_offset=st_name,
                entry_offset=entry_offset,
                bind=bind,
                type=stype,
                shndx=st_shndx,
                value=st_value,
                size=st_size,
            )
        )
    return symbols


def parse_rela_section(r: Reader, sections: list, symtab: Section, sym_count: int,
                       sec: Section):
    if sec.entsize != RELA_SIZE:
        raise PackError(
            "relocation section %r entry size %d (expected 24)"
            % (sec.name, sec.entsize),
            offset=sec.header_offset + 56,
            module=r.module,
        )
    if sec.size % RELA_SIZE:
        raise PackError(
            "relocation section %r size 0x%x is not a multiple of 24"
            % (sec.name, sec.size),
            offset=sec.header_offset + 32,
            module=r.module,
        )
    if sec.link >= len(sections) or sections[sec.link].type != SHT_SYMTAB:
        raise PackError(
            "relocation section %r symbol table link %d is invalid"
            % (sec.name, sec.link),
            offset=sec.header_offset + 40,
            module=r.module,
        )
    if sec.info >= len(sections) or sections[sec.info].index == 0:
        raise PackError(
            "relocation section %r target index %d out of range"
            % (sec.name, sec.info),
            offset=sec.header_offset + 44,
            module=r.module,
        )
    target = sections[sec.info]
    if target.alloc and target.type not in (SHT_PROGBITS, SHT_NOBITS):
        raise PackError(
            "relocation section %r targets unsupported section type %d"
            % (sec.name, target.type),
            offset=sec.header_offset + 44,
            module=r.module,
        )
    rs = RelocSection(
        section_index=sec.index,
        target_index=sec.info,
        symbol_index=sec.link,
    )
    count = sec.size // RELA_SIZE
    raw = r.read_at(sec.offset, sec.size) if sec.size else b""
    for i in range(count):
        base = i * RELA_SIZE
        r_offset = _u64(raw, base)
        r_info = _u64(raw, base + 8)
        r_addend = struct.unpack_from("<q", raw, base + 16)[0]
        r_sym = r_info >> 32
        r_type = r_info & 0xFFFFFFFF
        entry_offset = sec.offset + base
        if r_sym >= sym_count:
            raise PackError(
                "relocation in %r references symbol index %d out of range (%d)"
                % (sec.name, r_sym, sym_count),
                offset=entry_offset + 8,
                module=r.module,
            )
        width = SUPPORTED_RELOCS.get(r_type)
        if width is None:
            raise PackError(
                "unsupported relocation type %d in %r" % (r_type, sec.name),
                offset=entry_offset + 8,
                module=r.module,
            )
        if width:
            if r_offset + width > target.size:
                raise PackError(
                    "relocation out of target section: offset 0x%x + width %d "
                    "exceeds section %r size 0x%x"
                    % (r_offset, width, target.name, target.size),
                    offset=entry_offset,
                    module=r.module,
                )
            if target.type == SHT_NOBITS:
                raise PackError(
                    "relocation in %r targets SHT_NOBITS section %r"
                    % (sec.name, target.name),
                    offset=entry_offset,
                    module=r.module,
                )
        rs.relocs.append(
            Reloc(
                entry_offset=entry_offset,
                r_offset=r_offset,
                sym_index=r_sym,
                r_type=r_type,
                addend=r_addend,
                section_index=sec.index,
            )
        )
    return rs


def _read_plan(r: Reader, sec: Section):
    import json

    if sec.size > 4 * 1024 * 1024:
        raise PackError(
            "packing plan section %r is unreasonably large" % sec.name,
            offset=sec.header_offset + 32,
            module=r.module,
            kind="bad_plan",
        )
    raw = r.read_at(sec.offset, sec.size)
    try:
        plan = json.loads(raw.decode("utf-8"))
    except Exception:
        raise PackError(
            "packing plan section %r is not valid JSON" % sec.name,
            offset=sec.offset,
            module=r.module,
            kind="bad_plan",
        )
    if not isinstance(plan, dict) or plan.get("format") != "gsb-pack-v1":
        raise PackError(
            "packing plan section %r has unknown format" % sec.name,
            offset=sec.offset,
            module=r.module,
            kind="bad_plan",
        )
    return plan


def load_module(path: str, module_id: str, name: str) -> Module:
    with Reader(path, module=name) as r:
        ehdr = parse_ehdr(r)
        sections = parse_shdrs(r, ehdr)
        validate_sections(r, sections, ehdr["shstrndx"])

        symtab_idx = None
        plan = None
        for sec in sections:
            if sec.type == SHT_SYMTAB:
                if symtab_idx is not None:
                    raise PackError(
                        "more than one symbol table in module",
                        offset=sec.header_offset,
                        module=name,
                    )
                symtab_idx = sec.index
            if sec.name == ".gsb.plan" and sec.type != SHT_NOBITS:
                plan = _read_plan(r, sec)
        if symtab_idx is None:
            raise PackError("module has no symbol table", offset=0, module=name)
        symtab = sections[symtab_idx]
        if symtab.link >= len(sections):
            raise PackError(
                "symbol table string table link %d out of range" % symtab.link,
                offset=symtab.header_offset + 40,
                module=name,
            )
        strtab = sections[symtab.link]
        symbols = parse_symtab(r, sections, symtab, strtab)

        reloc_sections = []
        for sec in sections:
            if sec.type != SHT_RELA:
                continue
            if sec.link != symtab_idx:
                raise PackError(
                    "relocation section %r links symbol table %d, expected %d"
                    % (sec.name, sec.link, symtab_idx),
                    offset=sec.header_offset + 40,
                    module=name,
                )
            reloc_sections.append(
                parse_rela_section(r, sections, symtab, len(symbols), sec)
            )

        return Module(
            module_id=module_id,
            name=name,
            path=path,
            size=r.size,
            sections=sections,
            symbols=symbols,
            reloc_sections=reloc_sections,
            symtab_index=symtab_idx,
            symtab=symtab,
            plan=plan,
        )
