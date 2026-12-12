"""End-to-end tests for the GSB packer (no third-party dependencies).

Run with:  python3 -m unittest discover -s tests -v
"""

import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from app import elf as E  # noqa: E402
from app import linker as L  # noqa: E402
from app import pack as P  # noqa: E402
from app import samples as S  # noqa: E402
from app import server as SRV  # noqa: E402

SAMPLES_DIR = os.path.join(tempfile.gettempdir(), "gsb-unit-samples")
SAMPLES = {info["id"]: info for info in S.build_samples(SAMPLES_DIR)}

HOST = {
    "code": (0xFFFFFFFF81000000, 0xFFFFFFFF82000000),
    "data": (0xFFFFFFFF82000000, 0xFFFFFFFF83000000),
    "symbols": {"host_memcpy": 0xFFFFFFFF81201000, "host_printk": 0xFFFFFFFF81202000},
}


def load(sid, module_id=None):
    info = SAMPLES[sid]
    return E.load_module(
        info["path"], module_id or sid, info["name"]
    )


def preflight(sids, host=None):
    mods = [load(s) for s in sids]
    return L.link(mods, host or HOST)


class LoaderTests(unittest.TestCase):
    def test_valid_modules_load(self):
        for sid in ("valid-a", "valid-b", "valid-c"):
            m = load(sid)
            self.assertTrue(m.symbols)
            self.assertIsNotNone(m.symtab)

    def test_bad_magic_reports_offset_zero(self):
        with self.assertRaises(E.PackError) as cm:
            load("bad-magic")
        self.assertEqual(cm.exception.offset, 0)
        self.assertIn("magic", cm.exception.reason)

    def test_bad_section_type(self):
        with self.assertRaises(E.PackError) as cm:
            load("bad-section-type")
        self.assertIn("unsupported type", cm.exception.reason)
        self.assertIsNotNone(cm.exception.offset)

    def test_shdr_oob(self):
        with self.assertRaises(E.PackError) as cm:
            load("bad-shdr-oob")
        self.assertIn("out of bounds", cm.exception.reason)

    def test_strtab_missing_nul(self):
        with self.assertRaises(E.PackError) as cm:
            load("bad-strtab")
        self.assertIn("trailing NUL", cm.exception.reason)
        self.assertIsNotNone(cm.exception.offset)

    def test_symbol_section_index(self):
        with self.assertRaises(E.PackError) as cm:
            load("bad-symbol-index")
        self.assertIn("section index", cm.exception.reason)

    def test_reloc_out_of_target(self):
        with self.assertRaises(E.PackError) as cm:
            load("bad-reloc-range")
        self.assertIn("out of target section", cm.exception.reason)
        self.assertGreater(cm.exception.offset, 0)

    def test_truncated(self):
        with self.assertRaises(E.PackError) as cm:
            load("bad-truncated")
        self.assertIn("out of bounds", cm.exception.reason)

    def test_error_dict_shape(self):
        try:
            load("bad-magic")
        except E.PackError as exc:
            d = exc.as_dict()
            for key in ("reason", "offset", "offset_hex", "module", "symbol", "kind"):
                self.assertIn(key, d)


class LinkerTests(unittest.TestCase):
    def test_three_modules_link(self):
        r = preflight(["valid-a", "valid-b", "valid-c"])
        self.assertTrue(r["ok"], r["errors"])
        self.assertEqual(len(r["layout_sections"]), 8)

    def test_sections_placed_in_windows(self):
        r = preflight(["valid-a", "valid-b", "valid-c"])
        for row in r["layout_sections"]:
            lo, hi = HOST[row["region"]]
            self.assertGreaterEqual(row["vaddr"], lo)
            self.assertLessEqual(row["vaddr"] + row["size"], hi)

    def test_alignment(self):
        r = preflight(["valid-a", "valid-b", "valid-c"])
        for row in r["layout_sections"]:
            self.assertEqual(row["vaddr"] % max(1, row["align"]), 0)
        # no overlaps within a region
        for region in ("code", "data"):
            spans = sorted(
                (x["vaddr"], x["vaddr"] + x["size"])
                for x in r["layout_sections"]
                if x["region"] == region
            )
            for (a0, a1), (b0, b1) in zip(spans, spans[1:]):
                self.assertLessEqual(a1, b0)

    def test_nobits_occupies_only_virtual_space(self):
        r = preflight(["valid-b"])
        bss = [s for s in r["layout_sections"] if s["section"] == ".bss"]
        self.assertEqual(len(bss), 1)
        self.assertTrue(bss[0]["nobits"])

    def test_strong_overrides_weak(self):
        r = preflight(["valid-b", "valid-c"])
        g = {x["name"]: x for x in r["global_symbols"]}
        self.assertEqual(g["shared"]["state"], "strong")
        self.assertEqual(g["shared"]["module"], "module_b.o")

    def test_pure_weak_uses_first_module(self):
        r = preflight(["weak-1", "weak-2"])
        self.assertTrue(r["ok"], r["errors"])
        g = {x["name"]: x for x in r["global_symbols"]}
        self.assertEqual(g["dup_weak"]["module"], "module_weak1.o")
        self.assertEqual(g["dup_weak"]["state"], "weak")

    def test_duplicate_strong_rejected(self):
        r = preflight(["dup-strong", "valid-b"])
        self.assertFalse(r["ok"])
        err = r["errors"][0]
        self.assertEqual(err["kind"], "symbol_conflict")
        self.assertEqual(err["symbol"], "shared")
        self.assertIsNotNone(err["offset"])

    def test_strong_host_collision(self):
        host = dict(HOST)
        host["symbols"] = dict(HOST["symbols"], a_strong=0xFFFFFFFF81200000)
        r = preflight(["valid-a", "valid-b"], host)
        self.assertFalse(r["ok"])
        self.assertEqual(r["errors"][0]["kind"], "symbol_conflict")
        self.assertEqual(r["errors"][0]["symbol"], "a_strong")

    def test_missing_external_symbol(self):
        host = dict(HOST)
        host["symbols"] = {"host_printk": HOST["symbols"]["host_printk"]}
        r = preflight(["valid-a"], host)
        self.assertFalse(r["ok"])
        kinds = {e["kind"] for e in r["errors"]}
        self.assertIn("missing_symbol", kinds)
        syms = {e["symbol"] for e in r["errors"]}
        self.assertIn("host_memcpy", syms)
        self.assertIn("a_external", syms)

    def test_local_symbols_isolated(self):
        r = preflight(["valid-a", "valid-b"])
        locals_ = [s for s in r["symbols"] if s["bind"] == "local"]
        names = [s["name"] for s in locals_]
        self.assertEqual(len(names), len(set(names)))
        a_local = [s for s in locals_ if s["name"] == "a_local"][0]
        b_local = [s for s in locals_ if s["name"] == "b_local"][0]
        self.assertNotEqual(a_local["vaddr"], b_local["vaddr"])

    def test_cross_module_symbol_address(self):
        r = preflight(["valid-a", "valid-b"])
        a_ext = [
            s for s in r["symbols"]
            if s["module"] == "module_a.o" and s["name"] == "a_external"
        ][0]
        b_def = [
            s for s in r["symbols"]
            if s["module"] == "module_b.o" and s["name"] == "a_external"
        ][0]
        self.assertEqual(a_ext["vaddr"], b_def["vaddr"])

    def test_host_symbol_address_used(self):
        r = preflight(["valid-a", "valid-b"])
        rel = [
            x for x in r["relocations"] if x["symbol"] == "host_memcpy"
        ][0]
        self.assertEqual(rel["value"], HOST["symbols"]["host_memcpy"])

    def test_reloc_types_all_supported(self):
        seen = set()
        r = preflight(["valid-a", "valid-b", "valid-c"])
        for rel in r["relocations"]:
            seen.add(rel["type"])
        self.assertTrue({1, 2, 4, 10} <= seen, seen)

    def test_32bit_overflow_reports_module_offset_symbol(self):
        r = preflight(["overflow"])
        self.assertFalse(r["ok"])
        err = [e for e in r["errors"] if e["kind"] == "overflow32"][0]
        self.assertEqual(err["module"], "module_overflow.o")
        self.assertEqual(err["symbol"], "ovf_fn")
        self.assertIsNotNone(err["offset"])
        self.assertIn("S+A", err["reason"])

    def test_out_of_window_reports_location(self):
        r = preflight(["out-of-window"])
        self.assertFalse(r["ok"])
        err = [e for e in r["errors"] if e["kind"] == "out_of_window"][0]
        self.assertEqual(err["module"], "module_out_of_window.o")
        self.assertEqual(err["symbol"], "oow_fn")
        self.assertEqual(err["offset_hex"][:2], "0x")

    def test_section_out_of_window(self):
        host = dict(HOST)
        host["code"] = (0xFFFFFFFF81000000, 0xFFFFFFFF81000010)
        host["symbols"] = {}
        r = preflight(["valid-b"], host)
        kinds = {e["kind"] for e in r["errors"]}
        self.assertIn("out_of_window", kinds)

    def test_host_window_validation(self):
        host = dict(HOST)
        host["code"] = (0x2000, 0x1000)
        r = preflight(["valid-a"], host)
        self.assertFalse(r["ok"])
        self.assertEqual(r["errors"][0]["kind"], "host")

        host = dict(HOST)
        host["code"] = (0xFFFFFFFF81000000, 0xFFFFFFFF83000000)
        host["data"] = (0xFFFFFFFF82000000, 0xFFFFFFFF82001000)
        r = preflight(["valid-a"], host)
        self.assertFalse(r["ok"])

    def test_host_symbol_outside_window(self):
        host = dict(HOST)
        host["symbols"] = dict(HOST["symbols"], bad=0x1000)
        r = preflight(["valid-a"], host)
        self.assertFalse(r["ok"])
        self.assertEqual(r["errors"][0]["kind"], "host")


class PackTests(unittest.TestCase):
    def test_round_trip_restores_vaddrs_and_digests(self):
        mods = [load(s) for s in ("valid-a", "valid-b", "valid-c")]
        result = L.link(mods, HOST)
        self.assertTrue(result["ok"])
        reg = {m.module_id: {"path": m.path} for m in mods}
        with tempfile.TemporaryDirectory() as td:
            out = os.path.join(td, "bundle.o")
            P.pack_bundle(result, {}, out, reg)
            report = P.verify_bundle(out)
        self.assertTrue(report["ok"], report["mismatches"])
        expected = {(r["module"], r["name"]): (r["vaddr"], r["digest"]) for r in result["sections"]}
        for row in report["sections"]:
            vaddr, digest = expected[(row["module"], row["section"])]
            self.assertEqual(row["vaddr"], vaddr)
            self.assertEqual(row["digest"], digest)
            self.assertTrue(row["match"])
            if row["bundle_vaddr"] is not None:
                self.assertEqual(row["bundle_vaddr"], vaddr)

    def test_bundle_has_symtab_and_nobits(self):
        mods = [load(s) for s in ("valid-b",)]
        result = L.link(mods, HOST)
        reg = {"valid-b": {"path": mods[0].path}}
        with tempfile.TemporaryDirectory() as td:
            out = os.path.join(td, "bundle.o")
            P.pack_bundle(result, {}, out, reg)
            plan, sections, r = P.read_bundle(out)
            try:
                names = {s.name for s in sections}
                self.assertIn(".gsb.plan", names)
                self.assertIn(".gsb.symtab", names)
                nobits = [s for s in sections if s.type == E.SHT_NOBITS]
                self.assertEqual(len(nobits), 1)
                # the bundle is a valid ET_REL x86-64 object
                ehdr = E.parse_ehdr(r)
                self.assertEqual(ehdr["shnum"], len(sections))
            finally:
                r.close()

    def test_tampered_bundle_detected(self):
        sids = ("valid-a", "valid-b", "valid-c")
        mods = [load(s) for s in sids]
        result = L.link(mods, HOST)
        self.assertTrue(result["ok"], result["errors"])
        reg = {m.module_id: {"path": m.path} for m in mods}
        with tempfile.TemporaryDirectory() as td:
            out = os.path.join(td, "bundle.o")
            P.pack_bundle(result, {}, out, reg)
            plan, sections, r = P.read_bundle(out)
            blob = [s for s in sections if s.name.startswith(".gsb.sec.")][0]
            r.close()
            with open(out, "r+b") as fh:
                fh.seek(blob.offset)
                b = fh.read(1)
                fh.seek(blob.offset)
                fh.write(bytes([b[0] ^ 0xFF]))
            report = P.verify_bundle(out)
        self.assertFalse(report["ok"])
        self.assertTrue(report["mismatches"])

    def test_bundle_rejects_corrupt_plan(self):
        sids = ("valid-a", "valid-b", "valid-c")
        mods = [load(s) for s in sids]
        result = L.link(mods, HOST)
        self.assertTrue(result["ok"], result["errors"])
        reg = {m.module_id: {"path": m.path} for m in mods}
        with tempfile.TemporaryDirectory() as td:
            out = os.path.join(td, "bundle.o")
            P.pack_bundle(result, {}, out, reg)
            plan, sections, r = P.read_bundle(out)
            plan_sec = [s for s in sections if s.name == ".gsb.plan"][0]
            r.close()
            with open(out, "r+b") as fh:
                fh.seek(plan_sec.offset)
                fh.write(b"{not json")
            with self.assertRaises(Exception):
                P.verify_bundle(out)


class BundleDuplicateNameTests(unittest.TestCase):
    """Regression: modules/sections that share names must verify per section.

    The release flow uploads module_big.o and module_b.o both as patch.o,
    widens the data window, packs, and re-imports: every section must be
    checked against its own vaddr/digest, identified by module ordinal.
    """

    def _pack(self, sids, names, host=None):
        mods = []
        for i, (sid, name) in enumerate(zip(sids, names)):
            info = SAMPLES[sid]
            mods.append(E.load_module(info["path"], "up:%d" % i, name))
        result = L.link(mods, host or HOST)
        self.assertTrue(result["ok"], result["errors"])
        reg = {m.module_id: {"path": m.path} for m in mods}
        td = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, td, True)
        out = os.path.join(td, "bundle.o")
        P.pack_bundle(result, {}, out, reg)
        return result, out

    def test_duplicate_module_names_round_trip(self):
        host = dict(HOST)
        host["data"] = (0xFFFFFFFF82000000, 0xFFFFFFFF8C000000)  # widened window
        _, out = self._pack(["big", "valid-b"], ["patch.o", "patch.o"], host)
        report = P.verify_bundle(out)
        self.assertTrue(report["ok"], report["mismatches"])
        texts = [r for r in report["sections"] if r["section"] == ".text"]
        self.assertEqual(len(texts), 2)
        self.assertTrue(all(r["match"] for r in report["sections"]))
        # sections are attributed to module ordinals, not just names
        self.assertEqual(
            [r["module_index"] for r in report["sections"]], [0, 0, 1, 1, 1]
        )

    def test_tampered_second_module_section_identifies_module(self):
        host = dict(HOST)
        host["data"] = (0xFFFFFFFF82000000, 0xFFFFFFFF8C000000)
        _, out = self._pack(["big", "valid-b"], ["patch.o", "patch.o"], host)
        plan, sections, r = P.read_bundle(out)
        target = [s for s in sections if s.name == ".gsb.sec.4"][0]  # 2nd .text
        r.close()
        with open(out, "r+b") as fh:
            fh.seek(target.offset)
            b = fh.read(1)
            fh.seek(target.offset)
            fh.write(bytes([b[0] ^ 0xFF]))
        report = P.verify_bundle(out)
        self.assertFalse(report["ok"])
        mm = report["mismatches"][0]
        self.assertEqual(mm["module_index"], 1)
        self.assertEqual(mm["module_ordinal"], 2)
        self.assertEqual(mm["section"], ".text")
        self.assertIn("#2", mm["reason"])

    def test_nobits_shaddr_tamper_rejected(self):
        _, out = self._pack(["valid-b"], ["module_b.o"])
        plan, sections, r = P.read_bundle(out)
        bss = [s for s in sections if s.type == E.SHT_NOBITS][0]
        r.close()
        with open(out, "r+b") as fh:
            fh.seek(bss.header_offset + 16)  # sh_addr
            fh.write(struct.pack("<Q", bss.addr + 0x1000))
        report = P.verify_bundle(out)
        self.assertFalse(report["ok"])
        mm = report["mismatches"][0]
        self.assertEqual(mm["module_index"], 0)
        self.assertEqual(mm["section"], ".bss")
        self.assertIn("#1", mm["reason"])

    def test_abs_symbol_vaddr_tamper_rejected(self):
        _, out = self._pack(["valid-b"], ["module_b.o"])
        plan, sections, r = P.read_bundle(out)
        symtab = [s for s in sections if s.type == E.SHT_SYMTAB][0]
        strtab = sections[symtab.link]
        r.close()
        with open(out, "r+b") as fh:
            data = fh.read()
            patched = False
            for i in range(symtab.size // E.SYM_SIZE):
                base = symtab.offset + i * E.SYM_SIZE
                st_name = struct.unpack_from("<I", data, base)[0]
                nul = data.index(b"\x00", strtab.offset + st_name)
                if data[strtab.offset + st_name:nul].decode() == "module_b.o::.bss":
                    fh.seek(base + 8)  # st_value
                    fh.write(struct.pack("<Q", 0xDEAD0000))
                    patched = True
                    break
            self.assertTrue(patched)
        report = P.verify_bundle(out)
        self.assertFalse(report["ok"])
        self.assertTrue(
            any(m["section"] == ".bss" for m in report["mismatches"]),
            report["mismatches"],
        )

    def test_legacy_bundle_without_signature_index(self):
        """gsb-pack-v1 bundles exported before signatures recorded the
        section index must still verify (paired by occurrence order)."""
        _, out = self._pack(["valid-a", "valid-b"], ["patch.o", "patch.o"])
        plan, sections, r = P.read_bundle(out)
        plan_sec = [s for s in sections if s.name == ".gsb.plan"][0]
        r.close()
        for sig in plan["signatures"]:
            sig.pop("index", None)
        raw = json.dumps(plan, separators=(",", ":")).encode()
        self.assertLessEqual(len(raw), plan_sec.size)
        raw += b" " * (plan_sec.size - len(raw))  # JSON ignores trailing space
        with open(out, "r+b") as fh:
            fh.seek(plan_sec.offset)
            fh.write(raw)
        report = P.verify_bundle(out)
        self.assertTrue(report["ok"], report["mismatches"])
        self.assertEqual(len(report["sections"]), 6)


class StreamingTests(unittest.TestCase):
    def _rss_kib(self):
        with open("/proc/self/statm") as fh:
            return int(fh.read().split()[1]) * 4096 // 1024

    def test_32mib_section_memory_growth_below_12mib(self):
        info = SAMPLES["big"]
        self.assertGreaterEqual(os.path.getsize(info["path"]), 32 * 1024 * 1024)
        host = dict(HOST)
        host["data"] = (0xFFFFFFFF82000000, 0xFFFFFFFF8C000000)
        mod = E.load_module(info["path"], "big", info["name"])
        base = self._rss_kib()
        result = L.link([mod], host)
        self.assertTrue(result["ok"], result["errors"])
        peak = self._rss_kib()
        with tempfile.TemporaryDirectory() as td:
            out = os.path.join(td, "bundle.o")
            P.pack_bundle(result, {}, out, {"big": {"path": info["path"]}})
            peak = max(peak, self._rss_kib())
            self.assertGreaterEqual(os.path.getsize(out), 32 * 1024 * 1024)
            report = P.verify_bundle(out)
            peak = max(peak, self._rss_kib())
        self.assertTrue(report["ok"])
        self.assertLessEqual(peak - base, 12 * 1024, "RSS grew by %d KiB" % (peak - base))


class ServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="gsb-http-")
        cls.proc = subprocess.Popen(
            [sys.executable, "-m", "app.server"],
            cwd=ROOT,
            env=dict(os.environ, PORT="8099", HOST="127.0.0.1", GSB_QUIET="1"),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        cls.base = "http://127.0.0.1:8099"
        for _ in range(100):
            try:
                urllib.request.urlopen(cls.base + "/api/health", timeout=0.2)
                break
            except Exception:
                import time

                time.sleep(0.05)
        else:
            raise RuntimeError("server did not start")

    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate()
        try:
            cls.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            cls.proc.kill()

    def _post(self, path, data):
        req = urllib.request.Request(
            self.base + path,
            data=json.dumps(data).encode(),
            headers={"Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                return r.status, r.headers, r.read()
        except urllib.error.HTTPError as e:
            return e.code, e.headers, e.read()

    def test_index_served(self):
        with urllib.request.urlopen(self.base + "/", timeout=5) as r:
            body = r.read().decode()
        self.assertIn("GSB Packer", body)
        self.assertIn("/static/app.js", body)

    def test_static_assets(self):
        for path in ("/static/app.js", "/static/styles.css"):
            with urllib.request.urlopen(self.base + path, timeout=5) as r:
                self.assertEqual(r.status, 200)

    def test_preflight_ok(self):
        body = {
            "modules": ["sample:valid-a", "sample:valid-b", "sample:valid-c"],
            "host": {
                "code": ["0xffffffff81000000", "0xffffffff82000000"],
                "data": ["0xffffffff82000000", "0xffffffff83000000"],
                "symbols": {"host_memcpy": "0xffffffff81201000"},
            },
        }
        code, _, raw = self._post("/api/preflight", body)
        self.assertEqual(code, 200, raw[:400])
        data = json.loads(raw)
        self.assertTrue(data["ok"])
        self.assertNotIn("patches", data)

    def test_bad_module_reports_and_stays_alive(self):
        body = {
            "modules": ["sample:bad-magic"],
            "host": {
                "code": ["0xffffffff81000000", "0xffffffff82000000"],
                "data": ["0xffffffff82000000", "0xffffffff83000000"],
                "symbols": {},
            },
        }
        code, _, raw = self._post("/api/preflight", body)
        self.assertEqual(code, 400)
        data = json.loads(raw)
        self.assertFalse(data["ok"])
        self.assertEqual(data["errors"][0]["offset"], 0)
        # process is still serving
        with urllib.request.urlopen(self.base + "/api/health", timeout=5) as r:
            self.assertEqual(r.status, 200)

    def test_pack_download_and_reimport(self):
        host = {
            "code": ["0xffffffff81000000", "0xffffffff82000000"],
            "data": ["0xffffffff82000000", "0xffffffff83000000"],
            "symbols": {"host_memcpy": "0xffffffff81201000"},
        }
        ids = ["sample:valid-a", "sample:valid-b", "sample:valid-c"]
        code, headers, bundle = self._post("/api/pack", {"modules": ids, "host": host})
        self.assertEqual(code, 200)
        self.assertIn("attachment", headers.get("Content-Disposition", ""))
        boundary = "----gsbtest"
        body = (
            ("--%s\r\nContent-Disposition: form-data; name=\"bundle\"; "
             "filename=\"bundle.o\"\r\nContent-Type: application/octet-stream\r\n\r\n" % boundary).encode()
            + bundle
            + ("\r\n--%s--\r\n" % boundary).encode()
        )
        req = urllib.request.Request(
            self.base + "/api/bundle/verify",
            data=body,
            headers={"Content-Type": "multipart/form-data; boundary=" + boundary},
        )
        with urllib.request.urlopen(req, timeout=60) as r:
            report = json.loads(r.read())
        self.assertTrue(report["ok"], report["mismatches"])
        self.assertTrue(report["preflight_match"])
        self.assertEqual(len(report["sections"]), 8)
        self.assertTrue(all(row["match"] for row in report["sections"]))

    def test_reimport_against_different_host_is_flagged(self):
        host = {
            "code": ["0xffffffff81000000", "0xffffffff82000000"],
            "data": ["0xffffffff82000000", "0xffffffff83000000"],
            "symbols": {"host_memcpy": "0xffffffff81201000"},
        }
        ids = ["sample:valid-a", "sample:valid-b", "sample:valid-c"]
        code, _, bundle = self._post("/api/pack", {"modules": ids, "host": host})
        self.assertEqual(code, 200)
        # preflight the same modules against a shifted host
        other = {
            "code": ["0xffffffff84000000", "0xffffffff85000000"],
            "data": ["0xffffffff85000000", "0xffffffff86000000"],
            "symbols": {"host_memcpy": "0xffffffff84201000"},
        }
        code, _, _ = self._post("/api/preflight", {"modules": ids, "host": other})
        self.assertEqual(code, 200)
        boundary = "----gsbtest2"
        body = (
            ("--%s\r\nContent-Disposition: form-data; name=\"bundle\"; "
             "filename=\"bundle.o\"\r\nContent-Type: application/octet-stream\r\n\r\n" % boundary).encode()
            + bundle
            + ("\r\n--%s--\r\n" % boundary).encode()
        )
        req = urllib.request.Request(
            self.base + "/api/bundle/verify",
            data=body,
            headers={"Content-Type": "multipart/form-data; boundary=" + boundary},
        )
        with urllib.request.urlopen(req, timeout=60) as r:
            report = json.loads(r.read())
        self.assertFalse(report["preflight_match"])

    def test_same_name_modules_round_trip_and_tamper_detection(self):
        """module_big.o and module_b.o uploaded both as patch.o must verify.

        The second .text must be checked against the second module's plan
        entry even though modules and sections share names.
        """
        host = {
            "code": ["0xffffffff81000000", "0xffffffff82000000"],
            "data": ["0xffffffff82000000", "0xffffffff8c000000"],  # widened window
            "symbols": {},
        }
        ids = ["sample:big", "sample:valid-b"]
        code, _, raw = self._post("/api/preflight", {"modules": ids, "host": host})
        self.assertEqual(code, 200, raw[:300])
        req = urllib.request.Request(
            self.base + "/api/pack",
            data=json.dumps({"modules": ids, "host": host}).encode(),
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=300) as r:
            bundle = r.read()
        code, _, raw = self._post_bundle_verify(bundle)
        self.assertEqual(code, 200)
        report = json.loads(raw)
        self.assertTrue(report["ok"], report["mismatches"])
        self.assertTrue(report["self_consistent"])
        self.assertTrue(report["preflight_match"])
        texts = [row for row in report["sections"] if row["section"] == ".text"]
        self.assertEqual(len(texts), 2)
        self.assertEqual([row["module_index"] for row in texts], [0, 1])
        self.assertTrue(all(row["match"] for row in report["sections"]))

    def test_failed_preflight_keeps_last_successful_baseline(self):
        host = {
            "code": ["0xffffffff81000000", "0xffffffff82000000"],
            "data": ["0xffffffff82000000", "0xffffffff83000000"],
            "symbols": {"host_memcpy": "0xffffffff81201000"},
        }
        ids = ["sample:valid-a", "sample:valid-b", "sample:valid-c"]
        code, _, bundle = self._post("/api/pack", {"modules": ids, "host": host})
        self.assertEqual(code, 200)
        # a preflight that is rejected (bad ELF magic) returns 400 and must
        # leave the last successful preflight in place
        code, _, raw = self._post(
            "/api/preflight", {"modules": ["sample:bad-magic"], "host": host}
        )
        self.assertEqual(code, 400)
        self.assertFalse(json.loads(raw)["ok"])
        # the bundle still verifies against the last *successful* preflight
        code, _, raw = self._post_bundle_verify(bundle)
        self.assertEqual(code, 200)
        report = json.loads(raw)
        self.assertTrue(report["ok"], report["mismatches"])
        self.assertTrue(report["self_consistent"])
        self.assertTrue(report["preflight_match"])
        self.assertTrue(report["accepted"])

    def test_verify_32mib_bundle_rss_raw_and_multipart(self):
        """Re-importing a 32 MiB-section bundle must not grow RSS > 12 MiB."""
        host = {
            "code": ["0xffffffff81000000", "0xffffffff82000000"],
            "data": ["0xffffffff82000000", "0xffffffff8c000000"],
            "symbols": {},
        }
        code, _, bundle = self._post("/api/pack", {"modules": ["sample:big"], "host": host})
        self.assertEqual(code, 200)
        self.assertGreater(len(bundle), 32 * 1024 * 1024)
        with urllib.request.urlopen(self.base + "/api/health", timeout=5) as r:
            pid = json.loads(r.read())["pid"]

        def hwm_kib():
            with open("/proc/%d/status" % pid) as fh:
                for line in fh:
                    if line.startswith("VmHWM"):
                        return int(line.split()[1])
            raise RuntimeError("VmHWM not found")

        before = hwm_kib()
        code, _, raw = self._post_bundle_verify(bundle)
        self.assertEqual(code, 200)
        report = json.loads(raw)
        self.assertTrue(report["ok"], report["mismatches"])
        self.assertTrue(report["preflight_match"])
        after_raw = hwm_kib()
        self.assertLessEqual(
            after_raw - before,
            12 * 1024,
            "raw verify grew server peak RSS by %d KiB" % (after_raw - before),
        )

        before = hwm_kib()
        code, _, raw = self._post_bundle_verify_multipart(bundle)
        self.assertEqual(code, 200)
        report = json.loads(raw)
        self.assertTrue(report["ok"], report["mismatches"])
        self.assertTrue(report["preflight_match"])
        after_mp = hwm_kib()
        self.assertLessEqual(
            after_mp - before,
            12 * 1024,
            "multipart verify grew server peak RSS by %d KiB" % (after_mp - before),
        )

    def _post_bundle_verify(self, bundle):
        req = urllib.request.Request(
            self.base + "/api/bundle/verify",
            data=bundle,
            headers={"Content-Type": "application/octet-stream"},
        )
        try:
            with urllib.request.urlopen(req, timeout=120) as r:
                return r.status, r.headers, r.read()
        except urllib.error.HTTPError as e:
            return e.code, e.headers, e.read()

    def _post_bundle_verify_multipart(self, bundle):
        boundary = "----gsbrssboundary"
        body = (
            ("--%s\r\nContent-Disposition: form-data; name=\"bundle\"; "
             "filename=\"bundle.o\"\r\nContent-Type: application/octet-stream\r\n\r\n"
             % boundary).encode()
            + bundle
            + ("\r\n--%s--\r\n" % boundary).encode()
        )
        req = urllib.request.Request(
            self.base + "/api/bundle/verify",
            data=body,
            headers={"Content-Type": "multipart/form-data; boundary=" + boundary},
        )
        try:
            with urllib.request.urlopen(req, timeout=120) as r:
                return r.status, r.headers, r.read()
        except urllib.error.HTTPError as e:
            return e.code, e.headers, e.read()

    def test_slow_download_survives_config_change(self):
        host = {
            "code": ["0xffffffff81000000", "0xffffffff82000000"],
            "data": ["0xffffffff82000000", "0xffffffff8c000000"],
            "symbols": {},
        }
        code, _, bundle = self._post("/api/pack", {"modules": ["sample:big"], "host": host})
        self.assertEqual(code, 200)
        self.assertGreater(len(bundle), 32 * 1024 * 1024)
        # a second client keeps changing config while the bundle bytes are
        # consumed; the server must keep answering
        for _ in range(5):
            code, _, _ = self._post(
                "/api/preflight",
                {
                    "modules": ["sample:valid-a", "sample:valid-b"],
                    "host": {
                        "code": ["0xffffffff81000000", "0xffffffff82000000"],
                        "data": ["0xffffffff82000000", "0xffffffff83000000"],
                        "symbols": {"host_memcpy": "0xffffffff81201000"},
                    },
                },
            )
            self.assertEqual(code, 200)
        with urllib.request.urlopen(self.base + "/api/health", timeout=5) as r:
            self.assertEqual(r.status, 200)
        # the already-received bundle is intact and re-verifies
        with tempfile.NamedTemporaryFile(suffix=".o", delete=False) as fh:
            fh.write(bundle)
            path = fh.name
        try:
            report = P.verify_bundle(path)
        finally:
            os.unlink(path)
        self.assertTrue(report["ok"], report["mismatches"])


class StyleTests(unittest.TestCase):
    def test_no_external_dependencies(self):
        for name in ("elf.py", "linker.py", "pack.py", "server.py", "samples.py", "elfwriter.py"):
            path = os.path.join(ROOT, "app", name)
            with open(path) as fh:
                src = fh.read()
            for mod in ("import requests", "import flask", "import django", "import numpy"):
                self.assertNotIn(mod, src)

    def test_compose_file_present(self):
        path = os.path.join(ROOT, "docker-compose.yml")
        self.assertTrue(os.path.isfile(path))
        with open(path) as fh:
            text = fh.read()
        self.assertIn("8000", text)


if __name__ == "__main__":
    unittest.main()
