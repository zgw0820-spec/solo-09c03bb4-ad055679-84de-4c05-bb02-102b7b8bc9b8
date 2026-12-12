"""Symbol arbitration, section placement and SHT_RELA resolution."""

from __future__ import annotations

import hashlib
import struct

from . import elf as E

U32_MAX = 0xFFFFFFFF
I32_MIN = -(1 << 31)
I32_MAX = (1 << 31) - 1


def align_up(value: int, align: int) -> int:
    if align <= 1:
        return value
    return (value + align - 1) & ~(align - 1)


def _err(result, reason, module=None, offset=None, symbol=None, kind="error", **extra):
    e = E.PackError(reason, offset=offset, module=module, symbol=symbol, kind=kind)
    d = e.as_dict()
    d.update(extra)
    result["errors"].append(d)
    return e


def _window_contains(host, addr: int, size: int = 0) -> bool:
    for key in ("code", "data"):
        lo, hi = host[key]
        if addr >= lo and addr + size <= hi:
            return True
    return False


def _host_symbol_in_window(host, addr: int) -> bool:
    return _window_contains(host, addr, 0)


def validate_host(host) -> list:
    errors = []
    for key in ("code", "data"):
        try:
            lo, hi = host[key]
            lo = int(lo)
            hi = int(hi)
        except Exception:
            errors.append(
                {
                    "reason": "host %s window is not a valid [start, end] pair" % key,
                    "kind": "host",
                }
            )
            continue
        if lo < 0 or hi <= lo:
            errors.append(
                {
                    "reason": "host %s window invalid: start=0x%x end=0x%x "
                    "(need 0 <= start < end)" % (key, lo, hi),
                    "kind": "host",
                }
            )
        if hi > (1 << 64):
            errors.append(
                {
                    "reason": "host %s window end 0x%x exceeds 64-bit address space"
                    % (key, hi),
                    "kind": "host",
                }
            )
    try:
        a_lo, a_hi = host["code"]
        b_lo, b_hi = host["data"]
        if max(a_lo, b_lo) < min(a_hi, b_hi):
            errors.append(
                {
                    "reason": "host code window [0x%x,0x%x) overlaps data window "
                    "[0x%x,0x%x)" % (a_lo, a_hi, b_lo, b_hi),
                    "kind": "host",
                }
            )
    except Exception:
        pass
    for name, value in (host.get("symbols") or {}).items():
        try:
            v = int(value)
        except Exception:
            errors.append(
                {
                    "reason": "host symbol %r address is not an integer" % name,
                    "kind": "host",
                    "symbol": name,
                }
            )
            continue
        if not _host_symbol_in_window(host, v):
            errors.append(
                {
                    "reason": "host symbol %r address 0x%x lies outside the host windows"
                    % (name, v),
                    "kind": "host",
                    "symbol": name,
                }
            )
    return errors


def _place_sections(result, modules, host):
    """Assign virtual addresses to every SHF_ALLOC section."""
    cursors = {"code": host["code"][0], "data": host["data"][0]}
    placements = {}
    layout = []
    for mod in modules:
        placements[mod.module_id] = {}
        for sec in mod.sections:
            if not sec.alloc:
                continue
            if sec.flags & 0x400:  # SHF_TLS
                _err(
                    result,
                    "section %r uses SHF_TLS which is not supported" % sec.name,
                    module=mod.name,
                    offset=sec.header_offset + 8,
                )
                continue
            region = "data" if sec.writable else "code"
            align = sec.align if sec.align > 1 else 1
            if align & (align - 1):
                _err(
                    result,
                    "section %r alignment %d is not a power of two"
                    % (sec.name, align),
                    module=mod.name,
                    offset=sec.header_offset + 48,
                )
                continue
            base = align_up(cursors[region], align)
            end = base + sec.size
            win_lo, win_hi = host[region]
            if base < win_lo or end > win_hi:
                _err(
                    result,
                    "section %r does not fit host %s window: [0x%x,0x%x) "
                    "exceeds [0x%x,0x%x)"
                    % (sec.name, region, base, end, win_lo, win_hi),
                    module=mod.name,
                    offset=sec.header_offset + 24,
                    section=sec.name,
                    vaddr=base,
                    size=sec.size,
                    window=region,
                    kind="out_of_window",
                )
                # do not reserve the overflowing range
                continue
            cursors[region] = end
            placements[mod.module_id][sec.index] = {
                "vaddr": base,
                "region": region,
                "size": sec.size,
            }
            layout.append(
                {
                    "module": mod.name,
                    "module_id": mod.module_id,
                    "section": sec.name,
                    "index": sec.index,
                    "region": region,
                    "vaddr": base,
                    "size": sec.size,
                    "nobits": sec.is_nobits,
                    "align": align,
                }
            )
    result["layout_sections"] = layout
    result["window_usage"] = {
        "code": cursors["code"] - host["code"][0],
        "data": cursors["data"] - host["data"][0],
        "code_start": cursors["code"],
        "data_start": cursors["data"],
    }
    return placements


def _collect_definitions(result, modules, host):
    """Resolve global/weak symbol arbitration.

    Returns (once, host_symbols) where once maps a global name to the winning
    address *placeholder* (module + section/value) and local placement is
    handled separately.
    """
    defs = {}
    for mod in modules:
        for sym in mod.symbols:
            if not sym.defined:
                continue
            if sym.bind == E.STB_LOCAL:
                continue
            defs.setdefault(sym.name, []).append((mod, sym))

    host_syms = dict(host.get("symbols") or {})
    winners = {}
    # Host definitions are visible to every module (undefined references
    # resolve to them) and take part in arbitration against strong module
    # definitions.
    for hname, haddr in host_syms.items():
        winners[hname] = ("host", haddr)
    for name, entries in defs.items():
        strong = [(m, s) for (m, s) in entries if s.bind == E.STB_GLOBAL]
        weak = [(m, s) for (m, s) in entries if s.bind == E.STB_WEAK]
        if name in host_syms and strong:
            m, s = strong[0]
            _err(
                result,
                "strong symbol %r in module %r collides with host symbol "
                "(host address 0x%x)" % (name, m.name, host_syms[name]),
                module=m.name,
                offset=s.entry_offset,
                symbol=name,
                kind="symbol_conflict",
                host_address=int(host_syms[name]),
            )
            # the host definition wins so downstream relocations stay visible
            winners[name] = ("host", host_syms[name])
            continue
        if len(strong) > 1:
            first = strong[0]
            others = ", ".join(
                "%s@0x%x" % (m.name, s.entry_offset) for m, s in strong[1:]
            )
            _err(
                result,
                "duplicate strong symbol %r defined in %s (also %s)"
                % (name, first[0].name, others),
                module=first[0].name,
                offset=first[1].entry_offset,
                symbol=name,
                kind="symbol_conflict",
                duplicates=[
                    {"module": m.name, "offset": s.entry_offset} for m, s in strong
                ],
            )
            winners[name] = strong[0]  # first definition wins for reporting
            continue
        if strong:
            winners[name] = strong[0]
        elif name in host_syms:
            # host strong beats module weak
            winners[name] = ("host", host_syms[name])
        elif weak:
            winners[name] = weak[0]  # first module in selection order
        else:
            winners[name] = None
    return winners


def _symbol_address(result, mod, sym, placements, winners, host):
    """Virtual address of a symbol as used by a relocation."""
    if sym.shndx == E.SHN_ABS:
        return sym.value, "abs"
    if not sym.defined:
        winner = winners.get(sym.name)
        if winner is None:
            return None, "unresolved"
        if winner[0] == "host":
            return winner[1], "host"
        wmod, wsym = winner
        place = placements.get(wmod.module_id, {}).get(wsym.shndx)
        if place is None:
            return None, "unplaced"
        return place["vaddr"] + wsym.value, "global"
    if sym.bind == E.STB_LOCAL:
        place = placements.get(mod.module_id, {}).get(sym.shndx)
        if place is None:
            return None, "unplaced"
        return place["vaddr"] + sym.value, "local"
    winner = winners.get(sym.name)
    if winner is None:
        return None, "unresolved"
    if winner[0] == "host":
        return winner[1], "host"
    wmod, wsym = winner
    place = placements.get(wmod.module_id, {}).get(wsym.shndx)
    if place is None:
        return None, "unplaced"
    return place["vaddr"] + wsym.value, "global"


def _resolve_undefined(result, mod, sym, winners, host):
    if sym.shndx != E.SHN_UNDEF:
        return _symbol_address(result, mod, sym, {}, winners, host)[0], None
    winner = winners.get(sym.name)
    if winner is None:
        return None, "unresolved"
    if winner[0] == "host":
        return winner[1], "host"
    wmod, wsym = winner
    return None, "external-defined-elsewhere"


def link(modules, host, raw_modules=None):
    """Run layout + arbitration + relocation.

    modules: list[elf.Module] in selection order.
    host: {'code': (lo, hi), 'data': (lo, hi), 'symbols': {name: addr}}
    raw_modules: optional dict module_id -> Reader used for digests.
    """
    host = {
        "code": tuple(int(x) for x in host["code"]),
        "data": tuple(int(x) for x in host["data"]),
        "symbols": {str(k): int(v) for k, v in (host.get("symbols") or {}).items()},
    }
    result = {
        "ok": True,
        "errors": [],
        "host": {
            "code": list(host["code"]),
            "data": list(host["data"]),
            "symbols": dict(host["symbols"]),
        },
        "modules": [{"id": m.module_id, "name": m.name} for m in modules],
        "layout_sections": [],
        "window_usage": {},
        "symbols": [],
        "relocations": [],
        "sections": [],
        "warnings": [],
    }
    host_errors = validate_host(host)
    if host_errors:
        result["errors"].extend(host_errors)
        result["ok"] = False
        return result

    placements = _place_sections(result, modules, host)
    winners = _collect_definitions(result, modules, host)
    result["global_symbols"] = _global_symbol_report(result, modules, winners, host, placements)

    readers = raw_modules or {}
    result["patches"] = {}
    opened = []
    try:
        for mod in modules:
            r = readers.get(mod.module_id)
            if r is None:
                r = E.Reader(mod.path, module=mod.name)
                opened.append(r)
                readers[mod.module_id] = r
            _resolve_module(result, mod, r, placements, winners, host)
    finally:
        for r in opened:
            r.close()
    # ``patches`` (per-module, per-section relocated bytes) is what the
    # bundle writer overlays while streaming section contents.
    result["ok"] = not result["errors"]
    return result


def _global_symbol_report(result, modules, winners, host, placements):
    rows = []
    for name in sorted(winners):
        winner = winners[name]
        if winner is None:
            rows.append(
                {
                    "name": name,
                    "state": "unresolved",
                    "vaddr": None,
                }
            )
            continue
        if winner[0] == "host":
            rows.append(
                {
                    "name": name,
                    "state": "host",
                    "vaddr": winner[1],
                    "module": "<host>",
                }
            )
            continue
        wmod, wsym = winner
        place = placements.get(wmod.module_id, {}).get(wsym.shndx)
        vaddr = None
        if place is not None:
            vaddr = place["vaddr"] + wsym.value
        rows.append(
            {
                "name": name,
                "state": "weak" if wsym.bind == E.STB_WEAK else "strong",
                "vaddr": vaddr,
                "module": wmod.name,
                "section": (
                    wmod.sections[wsym.shndx].name
                    if wsym.shndx < len(wmod.sections)
                    else None
                ),
            }
        )
    return rows


def _resolve_module(result, mod, reader, placements, winners, host):
    local_patches = {}
    section_rows = []
    symbol_rows = []
    for sym in mod.symbols:
        if sym.index == 0:
            continue
        vaddr = None
        where = None
        if sym.shndx == E.SHN_ABS:
            vaddr = sym.value
            where = "<abs>"
        elif sym.shndx == E.SHN_UNDEF:
            winner = winners.get(sym.name)
            if winner is not None:
                if winner[0] == "host":
                    vaddr = winner[1]
                    where = "<host>"
                else:
                    wmod, wsym = winner
                    place = placements.get(wmod.module_id, {}).get(wsym.shndx)
                    if place:
                        vaddr = place["vaddr"] + wsym.value
                        where = wmod.name
        else:
            place = placements[mod.module_id].get(sym.shndx)
            if place is not None:
                vaddr = place["vaddr"] + sym.value
                where = mod.sections[sym.shndx].name
        symbol_rows.append(
            {
                "module": mod.name,
                "module_id": mod.module_id,
                "name": sym.name,
                "bind": {0: "local", 1: "global", 2: "weak"}.get(sym.bind, str(sym.bind)),
                "section": mod.sections[sym.shndx].name
                if 0 < sym.shndx < len(mod.sections)
                else ("<undef>" if sym.shndx == 0 else "<abs>"),
                "value": sym.value,
                "size": sym.size,
                "vaddr": vaddr,
                "resolved_from": where,
            }
        )
    result["symbols"].extend(symbol_rows)

    for rs in mod.reloc_sections:
        target = mod.sections[rs.target_index]
        place = placements[mod.module_id].get(rs.target_index)
        for rel in rs.relocs:
            sym = mod.symbols[rel.sym_index]
            row = {
                "module": mod.name,
                "module_id": mod.module_id,
                "section": target.name,
                "type": rel.r_type,
                "offset": rel.r_offset,
                "file_offset": rel.entry_offset,
                "symbol": sym.name or "#%d" % rel.sym_index,
                "symbol_index": rel.sym_index,
                "addend": rel.addend,
                "place": None,
                "value": None,
                "status": "ok",
            }
            if place is None:
                row["status"] = "error"
                row["reason"] = "target section is not placed"
                result["relocations"].append(row)
                continue
            P = place["vaddr"] + rel.r_offset
            row["place"] = P
            S, how = _symbol_address(result, mod, sym, placements, winners, host)
            if S is None:
                reason = (
                    "missing external symbol %r referenced by relocation"
                    % (sym.name or "#%d" % rel.sym_index)
                )
                if how == "unplaced":
                    reason = (
                        "symbol %r is defined in a section that is not placed"
                        % (sym.name or "#%d" % rel.sym_index)
                    )
                _err(
                    result,
                    reason,
                    module=mod.name,
                    offset=rel.entry_offset,
                    symbol=sym.name or None,
                    kind="missing_symbol" if how == "unresolved" else "error",
                    section=target.name,
                    relocation_offset=rel.r_offset,
                )
                row["status"] = "error"
                row["reason"] = reason
                result["relocations"].append(row)
                continue
            A = rel.addend
            status, value, patch, reason = _apply_reloc(
                result, mod, rel, target, S, A, P, sym, how, host
            )
            row["value"] = value
            row["status"] = status
            if reason:
                row["reason"] = reason
            if patch is not None:
                mod_patches = result["patches"].setdefault(mod.module_id, {}).setdefault(
                    rs.target_index, {}
                )
                prev = mod_patches.get(rel.r_offset)
                if prev is not None and prev != patch:
                    _err(
                        result,
                        "conflicting relocations at offset 0x%x of section %r"
                        % (rel.r_offset, target.name),
                        module=mod.name,
                        offset=rel.entry_offset,
                        symbol=sym.name or None,
                        kind="reloc_conflict",
                    )
                mod_patches[rel.r_offset] = patch
                local_patches.setdefault(rs.target_index, {})[rel.r_offset] = patch
            result["relocations"].append(row)

    digest_map = _digest_sections(result, mod, reader, local_patches)
    for sec in mod.sections:
        if not sec.alloc:
            continue
        place = placements[mod.module_id].get(sec.index)
        section_rows.append(
            {
                "module": mod.name,
                "module_id": mod.module_id,
                "name": sec.name,
                "index": sec.index,
                "vaddr": place["vaddr"] if place else None,
                "size": sec.size,
                "nobits": sec.is_nobits,
                "digest": digest_map.get(sec.index),
            }
        )
    result["sections"].extend(section_rows)


def _apply_reloc(result, mod, rel, target, S, A, P, sym, how, host):
    t = rel.r_type
    name = sym.name or "#%d" % rel.sym_index
    patch = None
    if t == E.R_X86_64_NONE:
        return "ok", None, None, None
    if t == E.R_X86_64_64:
        value = (S + A) & 0xFFFFFFFFFFFFFFFF
        if sym.shndx != E.SHN_ABS and not _window_contains(host, value, 8):
            reason = (
                "relocated address 0x%x for symbol %r is outside the host windows"
                % (value, name)
            )
            _err(
                result,
                reason,
                module=mod.name,
                offset=rel.entry_offset,
                symbol=sym.name or None,
                kind="out_of_window",
                section=target.name,
                relocation_offset=rel.r_offset,
                value=value,
            )
            return "error", value, None, reason
        patch = struct.pack("<Q", value)
        return "ok", value, patch, None
    if t in (E.R_X86_64_PC32, E.R_X86_64_PLT32):
        value = S + A - P
        if value < I32_MIN or value > I32_MAX:
            reason = (
                "32-bit relocation overflow for symbol %r: S+A-P=0x%x does not "
                "fit in signed 32 bits" % (name, value & 0xFFFFFFFFFFFFFFFF)
            )
            _err(
                result,
                reason,
                module=mod.name,
                offset=rel.entry_offset,
                symbol=sym.name or None,
                kind="overflow32",
                section=target.name,
                relocation_offset=rel.r_offset,
                value=value,
            )
            return "error", value, None, reason
        patch = struct.pack("<i", value)
        return "ok", value, patch, None
    if t == E.R_X86_64_32:
        value = S + A
        if value < 0 or value > U32_MAX:
            reason = (
                "32-bit relocation overflow for symbol %r: S+A=0x%x does not fit "
                "in unsigned 32 bits" % (name, value & 0xFFFFFFFFFFFFFFFF)
            )
            _err(
                result,
                reason,
                module=mod.name,
                offset=rel.entry_offset,
                symbol=sym.name or None,
                kind="overflow32",
                section=target.name,
                relocation_offset=rel.r_offset,
                value=value,
            )
            return "error", value, None, reason
        if sym.shndx != E.SHN_ABS and not _window_contains(host, value, 4):
            reason = (
                "relocated address 0x%x for symbol %r is outside the host windows"
                % (value, name)
            )
            _err(
                result,
                reason,
                module=mod.name,
                offset=rel.entry_offset,
                symbol=sym.name or None,
                kind="out_of_window",
                section=target.name,
                relocation_offset=rel.r_offset,
                value=value,
            )
            return "error", value, None, reason
        patch = struct.pack("<I", value)
        return "ok", value, patch, None
    if t == E.R_X86_64_32S:
        value = S + A
        if value < I32_MIN or value > I32_MAX:
            reason = (
                "32-bit relocation overflow for symbol %r: S+A=0x%x does not fit "
                "in signed 32 bits" % (name, value & 0xFFFFFFFFFFFFFFFF)
            )
            _err(
                result,
                reason,
                module=mod.name,
                offset=rel.entry_offset,
                symbol=sym.name or None,
                kind="overflow32",
                section=target.name,
                relocation_offset=rel.r_offset,
                value=value,
            )
            return "error", value, None, reason
        if sym.shndx != E.SHN_ABS and not _window_contains(host, value, 4):
            reason = (
                "relocated address 0x%x for symbol %r is outside the host windows"
                % (value, name)
            )
            _err(
                result,
                reason,
                module=mod.name,
                offset=rel.entry_offset,
                symbol=sym.name or None,
                kind="out_of_window",
                section=target.name,
                relocation_offset=rel.r_offset,
                value=value,
            )
            return "error", value, None, reason
        patch = struct.pack("<i", value)
        return "ok", value, patch, None
    reason = "unsupported relocation type %d" % t
    _err(
        result,
        reason,
        module=mod.name,
        offset=rel.entry_offset,
        symbol=sym.name or None,
        kind="error",
    )
    return "error", None, None, reason


def _digest_sections(result, mod, reader, patches):
    out = {}
    for sec in mod.sections:
        if not sec.alloc:
            continue
        try:
            out[sec.index] = _stream_digest(reader, sec, patches.get(sec.index))
        except E.PackError as exc:
            _err(
                result,
                "cannot digest section %r: %s" % (sec.name, exc.reason),
                module=mod.name,
                offset=exc.offset,
                symbol=None,
            )
            out[sec.index] = None
    return out


def _stream_digest(reader, sec, patches, chunk=E.CHUNK):
    h = hashlib.sha256()
    if sec.is_nobits:
        zero = b"\x00" * min(chunk, sec.size) if sec.size else b""
        left = sec.size
        while left:
            n = chunk if left > chunk else left
            h.update(zero[:n] if n <= len(zero) else b"\x00" * n)
            left -= n
        return h.hexdigest()
    # patches maps section-relative r_offset -> patched bytes
    items = sorted(patches.items()) if patches else []
    base = sec.offset
    idx = 0
    for pos, data in reader.iter_range(sec.offset, sec.size):
        end = pos + len(data)
        seg = bytearray(data)
        j = idx
        while j < len(items) and base + items[j][0] < end:
            rel = items[j][0]
            blob = items[j][1]
            s = max(base + rel, pos)
            e = min(base + rel + len(blob), end)
            if s < e:
                seg[s - pos : e - pos] = blob[s - (base + rel) : e - (base + rel)]
            j += 1
        while idx < len(items) and base + items[idx][0] + len(items[idx][1]) <= pos:
            idx += 1
        h.update(seg)
    return h.hexdigest()
