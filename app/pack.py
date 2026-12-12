"""Streaming bundle (.o) writer and reader.

Bundle layout (an ET_REL x86-64 object):

  0  null
  1  .gsb.plan        SHT_PROGBITS  JSON plan: host windows, host symbols,
                                     selection order, per-section vaddr,
                                     size, flags and post-relocation digest
  2+ .gsb.sec.<n>     one section per placed allocated section; SHT_NOBITS
                      sections stay SHT_NOBITS (address only), SHT_PROGBITS
                      sections carry their *post-relocation* bytes
  -  .gsb.symtab      SHT_SYMTAB, one SHN_ABS symbol per placed section plus
                      synthetic ``__host__<name>`` symbols
  -  .gsb.strtab
  -  .gsb.shstrtab

Importing a bundle replays the recorded plan: every section's virtual address
and streamed digest must equal what a preflight of the original modules
against the same host produced.
"""

from __future__ import annotations

import hashlib
import json
import os
import struct

from . import elf as E

PATCH_CHUNK = E.CHUNK


def build_plan(result):
    plan = {
        "format": "gsb-pack-v1",
        "host": {
            "code": list(result["host"]["code"]),
            "data": list(result["host"]["data"]),
            "symbols": dict(result["host"]["symbols"]),
        },
        "modules": [{"id": m["id"], "name": m["name"]} for m in result["modules"]],
        "sections": [],
        "signatures": [],
    }
    for row in result["layout_sections"]:
        plan["sections"].append(
            {
                "module": row["module"],
                "module_id": row["module_id"],
                "name": row["section"],
                "index": row["index"],
                "vaddr": row["vaddr"],
                "size": row["size"],
                "nobits": row["nobits"],
                "region": row["region"],
                "align": row["align"],
            }
        )
    for row in result["sections"]:
        if row["digest"] is None:
            continue
        plan["signatures"].append(
            {
                "module": row["module"],
                "module_id": row["module_id"],
                "name": row["name"],
                "index": row["index"],
                "vaddr": row["vaddr"],
                "size": row["size"],
                "nobits": row["nobits"],
                "digest": row["digest"],
            }
        )
    return plan


def _patches_for(result, module_id, sec_index):
    table = result.get("patches") or {}
    mod_table = table.get(module_id)
    if not mod_table:
        return None
    return mod_table.get(sec_index)


def _write_patched(out, reader, sec, patches):
    """Stream sec's bytes to out, overlaying relocation patches.

    patches maps section-relative offsets to replacement bytes.
    """
    if not patches:
        for _, data in reader.iter_range(sec.offset, sec.size):
            out.write(data)
        return
    items = sorted(patches.items())
    base = sec.offset
    idx = 0
    for pos, data in reader.iter_range(sec.offset, sec.size):
        end = pos + len(data)
        seg = bytearray(data)
        j = idx
        while j < len(items) and base + items[j][0] < end:
            rel, blob = items[j]
            s = max(base + rel, pos)
            e = min(base + rel + len(blob), end)
            if s < e:
                seg[s - pos : e - pos] = blob[s - (base + rel) : e - (base + rel)]
            j += 1
        while idx < len(items) and base + items[idx][0] + len(items[idx][1]) <= pos:
            idx += 1
        out.write(seg)


def _patch_digest(reader, sec, patches):
    h = hashlib.sha256()
    if sec.is_nobits:
        left = sec.size
        while left:
            n = min(PATCH_CHUNK, left)
            h.update(b"\x00" * n)
            left -= n
        return h.hexdigest()
    items = sorted(patches.items()) if patches else []
    base = sec.offset
    idx = 0
    for pos, data in reader.iter_range(sec.offset, sec.size):
        end = pos + len(data)
        seg = bytearray(data)
        j = idx
        while j < len(items) and base + items[j][0] < end:
            rel, blob = items[j]
            s = max(base + rel, pos)
            e = min(base + rel + len(blob), end)
            if s < e:
                seg[s - pos : e - pos] = blob[s - (base + rel) : e - (base + rel)]
            j += 1
        while idx < len(items) and base + items[idx][0] + len(items[idx][1]) <= pos:
            idx += 1
        h.update(seg)
    return h.hexdigest()


def pack_bundle(result, payload, out_path, registry):
    if not result.get("ok"):
        raise E.PackError("refusing to pack a failed preflight", kind="refused")

    plan = build_plan(result)
    plan_bytes = json.dumps(plan, separators=(",", ":")).encode("utf-8")

    names = bytearray(b"\x00")
    name_index = {b"": 0}
    # Elf64_Sym: st_name, st_info, st_other, st_shndx, st_value, st_size
    symbols = [struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0)]

    def add_symbol(name, value, size=0):
        raw = name.encode("utf-8")
        if raw not in name_index:
            name_index[raw] = len(names)
            names.extend(raw + b"\x00")
        # STB_GLOBAL << 4 | STT_NOTYPE, SHN_ABS
        symbols.append(
            struct.pack("<IBBHQQ", name_index[raw], 0x10, 0, E.SHN_ABS, value, size)
        )

    for row in result["sections"]:
        if row["digest"] is None:
            continue
        add_symbol("%s::%s" % (row["module"], row["name"]), row["vaddr"], row["size"])
    for name, value in sorted(result["host"]["symbols"].items()):
        add_symbol("__host__" + name, value)
    symtab_bytes = b"".join(symbols)
    strtab_bytes = bytes(names)

    placed = result["layout_sections"]
    blob_count = len(placed)
    section_names = [".gsb.plan"]
    section_names += [".gsb.sec.%d" % (i + 2) for i in range(blob_count)]
    section_names += [".gsb.symtab", ".gsb.strtab", ".gsb.shstrtab"]
    shstr = bytearray(b"\x00")
    name_offsets = []
    for name in section_names:
        name_offsets.append(len(shstr))
        shstr.extend(name.encode("utf-8") + b"\x00")
    shnum = 1 + len(section_names)
    shstrtab_index = shnum - 1

    offset = E.EHDR_SIZE
    plan_off = offset
    offset += len(plan_bytes)
    blob_offsets = {}
    for i, row in enumerate(placed):
        idx = 2 + i
        blob_offsets[idx] = offset
        if not row["nobits"]:
            offset += row["size"]
    symtab_off = offset
    offset += len(symtab_bytes)
    strtab_off = offset
    offset += len(strtab_bytes)
    shstr_off = offset
    offset += len(shstr)
    shoff = offset

    shdrs = [struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)]
    shdrs.append(
        struct.pack(
            "<IIQQQQIIQQ",
            name_offsets[0],
            E.SHT_PROGBITS,
            0,
            0,
            plan_off,
            len(plan_bytes),
            1,
            0,
            0,
            0,
        )
    )
    for i, row in enumerate(placed):
        idx = 2 + i
        flags = E.SHF_ALLOC | (E.SHF_WRITE if row["region"] == "data" else 0)
        stype = E.SHT_NOBITS if row["nobits"] else E.SHT_PROGBITS
        file_off = row["vaddr"] if row["nobits"] else blob_offsets[idx]
        shdrs.append(
            struct.pack(
                "<IIQQQQIIQQ",
                name_offsets[idx - 1],
                stype,
                flags,
                row["vaddr"],
                file_off,
                row["size"],
                0,
                0,
                row["align"] or 1,
                0,
            )
        )
    symtab_index = 2 + len(placed)
    strtab_index = symtab_index + 1
    shdrs.append(
        struct.pack(
            "<IIQQQQIIQQ",
            name_offsets[1 + len(placed)],
            E.SHT_SYMTAB,
            0,
            0,
            symtab_off,
            len(symtab_bytes),
            strtab_index,
            1,
            8,
            E.SYM_SIZE,
        )
    )
    shdrs.append(
        struct.pack(
            "<IIQQQQIIQQ",
            name_offsets[1 + len(placed) + 1],
            E.SHT_STRTAB,
            0,
            0,
            strtab_off,
            len(strtab_bytes),
            0,
            0,
            1,
            0,
        )
    )
    shdrs.append(
        struct.pack(
            "<IIQQQQIIQQ",
            name_offsets[1 + len(placed) + 2],
            E.SHT_STRTAB,
            0,
            0,
            shstr_off,
            len(shstr),
            0,
            0,
            1,
            0,
        )
    )

    ehdr = struct.pack(
        "<4sBBBBB7xHHIQQQIHHHHHH",
        E.ELF_MAGIC,
        2,
        1,
        1,
        0,
        0,
        E.ET_REL,
        E.EM_X86_64,
        1,
        0,
        0,
        shoff,
        0,
        E.EHDR_SIZE,
        0,
        0,
        E.SHDR_SIZE,
        shnum,
        shstrtab_index,
    )

    with open(out_path, "wb", buffering=1024 * 1024) as out:
        out.write(ehdr)
        out.write(plan_bytes)
        for row in placed:
            if row["nobits"]:
                continue
            info = registry.get(row["module_id"])
            if info is None:
                raise E.PackError(
                    "module %r vanished before packing" % row["module"],
                    kind="refused",
                )
            reader = E.Reader(info["path"], module=row["module"])
            try:
                source = _find_section(reader, row["module_id"], row["module"], row["index"])
                _write_patched(
                    out,
                    reader,
                    source,
                    _patches_for(result, row["module_id"], row["index"]),
                )
            finally:
                reader.close()
        out.write(symtab_bytes)
        out.write(strtab_bytes)
        out.write(bytes(shstr))
        for sh in shdrs:
            out.write(sh)
    return out_path


def _find_section(reader, module_id, module_name, index):
    ehdr = E.parse_ehdr(reader)
    sections = E.parse_shdrs(reader, ehdr)
    if index >= len(sections):
        raise E.PackError(
            "section index %d out of range in module %r" % (index, module_name)
        )
    return sections[index]


def read_bundle(path):
    """Return (plan, sections, reader).  Caller owns the reader."""
    r = E.Reader(path, module=os.path.basename(path))
    try:
        ehdr = E.parse_ehdr(r)
        sections = E.parse_shdrs(r, ehdr)
        E.validate_sections(r, sections, ehdr["shstrndx"])
        plan = None
        for sec in sections:
            if sec.name == ".gsb.plan":
                plan = json.loads(r.read_at(sec.offset, sec.size).decode("utf-8"))
        if plan is None or plan.get("format") != "gsb-pack-v1":
            raise E.PackError(
                "not a GSB bundle (missing or unknown .gsb.plan)",
                offset=0,
                module=os.path.basename(path),
                kind="bad_bundle",
            )
        return plan, sections, r
    except Exception:
        r.close()
        raise


def verify_bundle(path):
    """Re-read a bundle and compare every recorded signature."""
    plan, sections, r = read_bundle(path)
    try:
        return _verify_bundle(plan, sections, r)
    finally:
        r.close()


def _pair_signatures(placed, sigs):
    """Pair every plan signature with its placed-section position.

    Current plans record the section index inside the module, which is
    unambiguous even when modules and sections share names.  Legacy
    gsb-pack-v1 plans (exported before that field existed) are paired by
    occurrence order within (module_id, name): both lists were emitted in
    module order then section order, so the k-th signature with a given key
    corresponds to the k-th placed section with the same key.
    """
    by_index = {}
    by_name = {}
    for pos, row in enumerate(placed):
        by_index.setdefault((row.get("module_id"), row.get("index")), []).append(pos)
        by_name.setdefault((row.get("module_id"), row.get("name")), []).append(pos)
    used = set()
    pairs = []
    for sig in sigs:
        pos = None
        idx = sig.get("index")
        if idx is not None:
            for cand in by_index.get((sig.get("module_id"), idx), []):
                if cand not in used:
                    pos = cand
                    break
        if pos is None:
            for cand in by_name.get((sig.get("module_id"), sig.get("name")), []):
                if cand not in used:
                    pos = cand
                    break
        if pos is not None:
            used.add(pos)
        pairs.append((sig, pos))
    return pairs


def _module_label(ordinals, sig):
    """Human label 'module #N' (1-based) for a signature's module."""
    mod_ord = ordinals.get(sig.get("module_id"))
    if mod_ord is None:
        return "module %r" % sig.get("module")
    return "module #%d %r" % (mod_ord + 1, sig.get("module"))


def _verify_bundle(plan, sections, r):
    by_index = {s.index: s for s in sections}
    placed = plan.get("sections", [])
    sigs = plan.get("signatures", [])
    modules = plan.get("modules", [])
    ordinals = {m.get("id"): i for i, m in enumerate(modules)}
    pairs = _pair_signatures(placed, sigs)
    mismatches = []
    rows = []

    def mismatch(sig, sec_index, reason):
        mod_ord = ordinals.get(sig.get("module_id"))
        mismatches.append(
            {
                "reason": reason,
                "module": sig.get("module"),
                "module_index": mod_ord,
                "module_ordinal": None if mod_ord is None else mod_ord + 1,
                "section": sig.get("name"),
                "section_index": sec_index,
                "kind": "bundle_mismatch",
            }
        )

    # bundle section at shdr index 2 + i holds placed section i
    gsb_secs = [s for s in sections if s.name.startswith(".gsb.sec.")]
    if len(gsb_secs) != len(placed):
        mismatches.append(
            {
                "reason": "bundle carries %d .gsb.sec.* sections but the plan "
                "records %d placed sections" % (len(gsb_secs), len(placed)),
                "module": None,
                "module_index": None,
                "module_ordinal": None,
                "section": None,
                "section_index": None,
                "kind": "bundle_mismatch",
            }
        )

    for sig, pos in pairs:
        mod_ord = ordinals.get(sig.get("module_id"))
        sec_index = sig.get("index")
        if sec_index is None and pos is not None:
            sec_index = placed[pos].get("index")
        label = _module_label(ordinals, sig)
        if pos is None:
            mismatch(
                sig,
                sec_index,
                "bundle is missing section %r of %s"
                % (sig.get("name"), label),
            )
            continue
        idx = 2 + pos
        sec = by_index.get(idx)
        if sec is None:
            mismatch(
                sig,
                sec_index,
                "bundle is missing section %r of %s (expected at section "
                "header %d)" % (sig.get("name"), label, idx),
            )
            continue
        problems = []
        if sec.is_nobits != bool(sig.get("nobits")):
            problems.append(
                "type changed (plan %s, bundle %s)"
                % (
                    "SHT_NOBITS" if sig.get("nobits") else "SHT_PROGBITS",
                    "SHT_NOBITS" if sec.is_nobits else "SHT_PROGBITS",
                )
            )
        if sec.size != sig.get("size"):
            problems.append(
                "size 0x%x != plan 0x%x" % (sec.size, sig.get("size") or 0)
            )
        # the recorded virtual address must match for *every* section,
        # including SHT_NOBITS ones (their sh_addr is all they carry)
        if sec.addr != sig.get("vaddr"):
            problems.append(
                "vaddr 0x%x != plan 0x%x" % (sec.addr, sig.get("vaddr") or 0)
            )
        digest = _patch_digest(r, sec, None)
        if digest != sig.get("digest"):
            problems.append("digest mismatch")
        ok = not problems
        rows.append(
            {
                "module": sig.get("module"),
                "module_index": mod_ord,
                "module_ordinal": None if mod_ord is None else mod_ord + 1,
                "section": sig.get("name"),
                "section_index": sec_index,
                "vaddr": sig.get("vaddr"),
                "bundle_vaddr": sec.addr,
                "size": sig.get("size"),
                "bundle_size": sec.size,
                "digest": sig.get("digest"),
                "bundle_digest": digest,
                "match": ok,
            }
        )
        for problem in problems:
            mismatch(
                sig,
                sec_index,
                "%s section %r (section index %s): %s"
                % (label, sig.get("name"), sec_index, problem),
            )

    # --- .gsb.symtab: one SHN_ABS symbol per signed section, in plan order,
    # followed by __host__<name> symbols.  Values must reproduce the plan.
    symbols = []
    symtab = None
    for sec in sections:
        if sec.type == E.SHT_SYMTAB:
            symtab = sec
            break
    if symtab is not None:
        symbols = _read_abs_symbols(r, sections, symtab)
    sec_syms = []
    host_syms = {}
    for sym in symbols:
        name = sym["name"]
        if name.startswith("__host__"):
            host_syms.setdefault(name[len("__host__"):], []).append(sym)
        elif "::" in name:
            sec_syms.append(sym)
    if len(sec_syms) != len(sigs):
        mismatches.append(
            {
                "reason": "bundle symbol table lists %d section symbols but "
                "the plan records %d signed sections"
                % (len(sec_syms), len(sigs)),
                "module": None,
                "module_index": None,
                "module_ordinal": None,
                "section": None,
                "section_index": None,
                "kind": "bundle_mismatch",
            }
        )
    for sym, (sig, pos) in zip(sec_syms, pairs):
        mod_ord = ordinals.get(sig.get("module_id"))
        sec_index = sig.get("index")
        if sec_index is None and pos is not None:
            sec_index = placed[pos].get("index")
        label = _module_label(ordinals, sig)
        want_name = "%s::%s" % (sig.get("module"), sig.get("name"))
        problems = []
        if sym["name"] != want_name:
            problems.append("symbol renamed to %r" % sym["name"])
        if sym["vaddr"] != sig.get("vaddr"):
            problems.append(
                "symbol vaddr 0x%x != plan 0x%x"
                % (sym["vaddr"], sig.get("vaddr") or 0)
            )
        if sym["size"] != sig.get("size"):
            problems.append(
                "symbol size 0x%x != plan 0x%x"
                % (sym["size"], sig.get("size") or 0)
            )
        sym["module"] = sig.get("module")
        sym["module_index"] = mod_ord
        sym["section"] = sig.get("name")
        sym["expected_vaddr"] = sig.get("vaddr")
        sym["digest"] = sig.get("digest")
        sym["match"] = not problems
        for problem in problems:
            mismatch(
                sig,
                sec_index,
                "%s section %r (section index %s): %s"
                % (label, sig.get("name"), sec_index, problem),
            )
    expected_host = {
        str(k): int(v)
        for k, v in (plan.get("host", {}).get("symbols") or {}).items()
    }
    for name, want in sorted(expected_host.items()):
        got = host_syms.get(name)
        if not got:
            mismatches.append(
                {
                    "reason": "host symbol %r is missing from the bundle "
                    "symbol table" % name,
                    "module": "<host>",
                    "module_index": None,
                    "module_ordinal": None,
                    "section": None,
                    "section_index": None,
                    "kind": "bundle_mismatch",
                }
            )
            continue
        for sym in got:
            sym["expected_vaddr"] = want
            sym["match"] = sym["vaddr"] == want
            if not sym["match"]:
                mismatches.append(
                    {
                        "reason": "host symbol %r vaddr 0x%x != plan 0x%x"
                        % (name, sym["vaddr"], want),
                        "module": "<host>",
                        "module_index": None,
                        "module_ordinal": None,
                        "section": None,
                        "section_index": None,
                        "kind": "bundle_mismatch",
                    }
                )
    for name, syms in sorted(host_syms.items()):
        if name not in expected_host:
            for sym in syms:
                sym["match"] = False
            mismatches.append(
                {
                    "reason": "unexpected host symbol %r in the bundle "
                    "symbol table" % name,
                    "module": "<host>",
                    "module_index": None,
                    "module_ordinal": None,
                    "section": None,
                    "section_index": None,
                    "kind": "bundle_mismatch",
                }
            )
    ok = not mismatches
    return {
        "ok": ok,
        "self_consistent": ok,
        "format": plan.get("format"),
        "host": plan.get("host"),
        "modules": modules,
        "symbols": symbols,
        "sections": rows,
        "mismatches": mismatches,
    }


def _read_abs_symbols(reader, sections, symtab):
    out = []
    if symtab.size % E.SYM_SIZE:
        return out
    strtab = sections[symtab.link] if symtab.link < len(sections) else None
    count = symtab.size // E.SYM_SIZE
    for pos, data in reader.iter_range(symtab.offset, symtab.size):
        base = pos - symtab.offset
        for i in range(0, len(data) - len(data) % E.SYM_SIZE, E.SYM_SIZE):
            st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack_from(
                "<IBBHQQ", data, i
            )
            name = ""
            if strtab is not None and st_name < strtab.size:
                raw = reader.read_at(strtab.offset + st_name, min(256, strtab.size - st_name))
                nul = raw.find(b"\x00")
                name = raw[: nul if nul >= 0 else len(raw)].decode("utf-8", "replace")
            out.append(
                {
                    "name": name,
                    "vaddr": st_value,
                    "size": st_size,
                    "shndx": st_shndx,
                    "bind": st_info >> 4,
                    "module": "<host>" if name.startswith("__host__") else None,
                }
            )
    return out
