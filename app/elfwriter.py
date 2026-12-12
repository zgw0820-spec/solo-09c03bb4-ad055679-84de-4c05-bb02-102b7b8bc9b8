"""Minimal ELF64 x86-64 relocatable writer used to build built-in samples.

Not a general assembler: sections carry raw byte payloads, symbols are
declared with explicit values, relocations reference symbols by name.
"""

from __future__ import annotations

import struct

from . import elf as E


class SectionDef:
    def __init__(self, name, stype, flags=0, data=b"", size=None, align=1,
                 link=None, info=0, entsize=0):
        self.name = name
        self.type = stype
        self.flags = flags
        self.data = data
        self.size = len(data) if size is None else size
        self.align = align
        self.link = link
        self.info = info
        self.entsize = entsize


class SymbolDef:
    def __init__(self, name, section="", value=0, size=0, bind=E.STB_LOCAL,
                 stype=0, shndx=None):
        self.name = name
        self.section = section  # section name, "" means UNDEF
        self.value = value
        self.size = size
        self.bind = bind
        self.type = stype
        self.shndx = shndx


class RelocDef:
    def __init__(self, section, offset, symbol, rtype, addend=0):
        self.section = section  # target section name
        self.offset = offset
        self.symbol = symbol
        self.type = rtype
        self.addend = addend


def build(sections, symbols, relocs, symtab_strtab_entries=None):
    """Return the bytes of a valid ET_REL object.

    sections: list[SectionDef] in the order they should appear after the
              implicit null section.  The writer appends .symtab, .strtab,
              .rela.* and .shstrtab itself.
    """
    secs = [SectionDef("", E.SHT_NULL)] + list(sections)
    idx = {s.name: i for i, s in enumerate(secs)}
    # section payload offsets are assigned after we know everything
    symtab_index = len(secs)
    strtab_index = symtab_index + 1
    secs.append(
        SectionDef(".symtab", E.SHT_SYMTAB, align=8, link=strtab_index,
                   info=0, entsize=E.SYM_SIZE)
    )
    secs.append(SectionDef(".strtab", E.SHT_STRTAB, align=1))

    rela_groups = {}
    for rel in relocs:
        rela_groups.setdefault(rel.section, []).append(rel)
    rela_sections = []
    for target_name, entries in rela_groups.items():
        name = ".rela" + target_name if target_name else ".rela"
        rd = SectionDef(
            name, E.SHT_RELA, align=8, link=symtab_index,
            info=idx[target_name], entsize=E.RELA_SIZE,
        )
        rela_sections.append((rd, entries))
        secs.append(rd)

    shstr_index = len(secs)
    secs.append(SectionDef(".shstrtab", E.SHT_STRTAB, align=1))
    for s in secs:
        s.index = None
    for i, s in enumerate(secs):
        s.index = i

    # symbol table: null + locals + globals/weaks, with sh_info = first global
    strtab = bytearray(b"\x00")
    stroff = {"": 0}

    def str_add(name):
        if name not in stroff:
            stroff[name] = len(strtab)
            strtab.extend(name.encode() + b"\x00")
        return stroff[name]

    sym_entries = []
    sym_index = {}
    locals_ = [SymbolDef("", "", 0, 0, E.STB_LOCAL)]
    globals_ = []
    for s in symbols:
        (locals_ if s.bind == E.STB_LOCAL else globals_).append(s)
    ordered = locals_ + globals_
    for i, s in enumerate(ordered):
        shndx = s.shndx
        if shndx is None:
            if s.section == "":
                shndx = E.SHN_UNDEF
            elif s.section == "<abs>":
                shndx = E.SHN_ABS
            else:
                shndx = idx[s.section]
        info = (s.bind << 4) | s.type
        sym_entries.append(
            struct.pack(
                "<IBBHQQ",
                str_add(s.name),
                info,
                0,
                shndx,
                s.value,
                s.size,
            )
        )
        sym_index[s.name] = i
    symtab_bytes = b"".join(sym_entries)
    strtab_bytes = bytes(strtab)
    secs[symtab_index].info = len(locals_)
    secs[symtab_index].data = symtab_bytes
    secs[symtab_index].size = len(symtab_bytes)
    secs[strtab_index].data = strtab_bytes
    secs[strtab_index].size = len(strtab_bytes)

    for rd, entries in rela_sections:
        raw = b"".join(
            struct.pack(
                "<QQq",
                e.offset,
                (sym_index[e.symbol] << 32) | e.type,
                e.addend,
            )
            for e in entries
        )
        rd.data = raw
        rd.size = len(raw)

    shstr = bytearray(b"\x00")
    name_off = {}
    for s in secs:
        if s.name not in name_off:
            name_off[s.name] = len(shstr)
            shstr += s.name.encode() + b"\x00"
    secs[shstr_index].data = bytes(shstr)
    secs[shstr_index].size = len(shstr)

    # assign file offsets
    offset = E.EHDR_SIZE
    for s in secs:
        if s.type == E.SHT_NOBITS:
            s.offset = offset
            continue
        if s.align > 1:
            offset = (offset + s.align - 1) & ~(s.align - 1)
        s.offset = offset
        offset += s.size
    shoff = offset
    if shoff % 8:
        shoff += 8 - (shoff % 8)

    ehdr = struct.pack(
        "<4sBBBBB7xHHIQQQIHHHHHH",
        E.ELF_MAGIC, 2, 1, 1, 0, 0,
        E.ET_REL, E.EM_X86_64, 1,
        0, 0, shoff, 0, E.EHDR_SIZE, 0, 0, E.SHDR_SIZE, len(secs), shstr_index,
    )
    out = bytearray(ehdr)
    for s in secs:
        if s.type == E.SHT_NOBITS:
            continue
        if len(out) < s.offset:
            out += b"\x00" * (s.offset - len(out))
        out += s.data
    if len(out) < shoff:
        out += b"\x00" * (shoff - len(out))
    for s in secs:
        link = s.link if s.link is not None else 0
        out += struct.pack(
            "<IIQQQQIIQQ",
            name_off[s.name],
            s.type,
            s.flags,
            0,
            s.offset,
            s.size,
            link,
            s.info,
            s.align,
            s.entsize,
        )
    return bytes(out)


def build_with_plan(plan_section_json, sections, symbols, relocs):
    """Same as build() but injects a .gsb.plan PROGBITS section."""
    import json as _json

    plan = PlanSection = SectionDef(
        ".gsb.plan",
        E.SHT_PROGBITS,
        data=_json.dumps(plan_section_json).encode(),
        align=1,
    )
    return build([plan] + list(sections), symbols, relocs)
