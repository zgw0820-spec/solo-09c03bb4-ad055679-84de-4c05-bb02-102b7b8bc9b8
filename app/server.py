"""Small dependency-free HTTP server for the GSB packer/preflight UI."""

from __future__ import annotations

import json
import os
import re
import shutil
import tempfile
import threading
import uuid
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs, unquote

from . import elf as E
from . import linker as L
from . import samples as S
from . import pack as P

STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
MAX_UPLOAD = 512 * 1024 * 1024


class State:
    def __init__(self):
        self.lock = threading.Lock()
        self.modules = {}  # id -> {'name','path','size','valid',...}
        self.order = []
        self.in_use = []  # module ids referenced by the most recent preflight
        self.pack_failures = []
        sample_dir = os.environ.get("GSB_SAMPLES_DIR") or os.path.join(
            tempfile.gettempdir(), "gsb-samples"
        )
        self.samples = S.build_samples(sample_dir)
        self.sample_ids = {}
        for info in self.samples:
            sid = "sample:" + info["id"]
            self.sample_ids[info["id"]] = sid
            self.modules[sid] = {
                "id": sid,
                "name": info["name"],
                "path": info["path"],
                "size": os.path.getsize(info["path"]),
                "source": "sample",
                "valid": info["valid"],
                "expect": info.get("expect"),
                "description": info.get("description", ""),
            }
            self.order.append(sid)
        self.last_result = None
        # the most recent *successful* preflight; bundle verification is
        # always compared against this baseline, even when a later
        # preflight attempt was rejected (e.g. bad ELF magic).
        self.last_success = None

    def module_info(self, mid):
        info = self.modules.get(mid)
        if info is None:
            return None
        return {
            "id": mid,
            "name": info["name"],
            "size": info["size"],
            "source": info["source"],
            "valid": info.get("valid", True),
            "expect": info.get("expect"),
            "description": info.get("description", ""),
            "in_use": mid in self.in_use,
        }

    def snapshot(self):
        with self.lock:
            return {
                "last_result": self.last_result,
                "last_success": self.last_success,
                "pack_failures": list(self.pack_failures),
                "in_use": list(self.in_use),
            }


STATE = State()


def _json_default(obj):
    if isinstance(obj, (set, tuple)):
        return list(obj)
    return str(obj)


def _num(text):
    text = text.strip()
    if not text:
        raise ValueError("empty number")
    return int(text, 0)


def parse_host(payload) -> dict:
    host = payload.get("host") or payload
    out = {}
    for key in ("code", "data"):
        raw = host.get(key) if isinstance(host, dict) else None
        if raw is None:
            raise ValueError("host %s window is required" % key)
        if isinstance(raw, str):
            parts = re.split(r"\s*(?:\.\.|,|~|-| to )\s*", raw.strip())
            parts = [p for p in parts if p != ""]
            if len(parts) != 2:
                raise ValueError(
                    "host %s window must be '<start>-<end>' or [start, end]" % key
                )
            out[key] = (_num(parts[0]), _num(parts[1]))
        elif isinstance(raw, (list, tuple)) and len(raw) == 2:
            out[key] = (_num(str(raw[0])), _num(str(raw[1])))
        else:
            raise ValueError("host %s window must be a pair of addresses" % key)
    syms = host.get("symbols") if isinstance(host, dict) else None
    parsed = {}
    if isinstance(syms, dict):
        for k, v in syms.items():
            parsed[str(k)] = _num(str(v))
    elif isinstance(syms, list):
        for line in syms:
            if not isinstance(line, str):
                raise ValueError("host symbol entries must be strings")
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if "=" not in line:
                raise ValueError("host symbol line %r must be name=0xADDR" % line)
            name, value = line.split("=", 1)
            parsed[name.strip()] = _num(value)
    elif isinstance(syms, str):
        for line in syms.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if "=" not in line:
                raise ValueError("host symbol line %r must be name=0xADDR" % line)
            name, value = line.split("=", 1)
            parsed[name.strip()] = _num(value)
    elif syms:
        raise ValueError("host symbols must be an object or name=addr lines")
    out["symbols"] = parsed
    return out


class _PushbackReader:
    """Minimal buffered reader with pushback, used by the multipart parser."""

    def __init__(self, fh):
        self.fh = fh
        self.buf = b""

    def read(self, n):
        if self.buf:
            if len(self.buf) >= n:
                out, self.buf = self.buf[:n], self.buf[n:]
                return out
            out, self.buf = self.buf, b""
            return out + self.fh.read(n - len(out))
        return self.fh.read(n)


def _multipart_boundary(ctype):
    for part in ctype.split(";"):
        part = part.strip()
        if part.startswith("boundary="):
            value = part[len("boundary="):].strip()
            if len(value) >= 2 and value.startswith('"') and value.endswith('"'):
                value = value[1:-1]
            if value:
                return value.encode("latin-1")
    return None


def _skip_to_delimiter(src, delim):
    """Advance past the first delimiter line (any preamble is dropped)."""
    pending = b""
    while True:
        idx = pending.find(delim)
        if idx >= 0:
            src.buf = pending[idx + len(delim):] + src.buf
            return True
        keep = len(delim) - 1
        if len(pending) > keep:
            pending = pending[-keep:]
        data = src.read(E.CHUNK)
        if not data:
            return False
        pending += data


def _read_part_headers(src):
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = src.read(65536)
        if not chunk:
            raise ValueError("malformed multipart upload")
        data += chunk
        if len(data) > 1024 * 1024:
            raise ValueError("multipart part headers too large")
    head, rest = data.split(b"\r\n\r\n", 1)
    src.buf = rest + src.buf
    headers = {}
    for line in head.split(b"\r\n"):
        if b":" in line:
            key, value = line.split(b":", 1)
            headers[key.strip().lower().decode("latin-1")] = value.strip().decode(
                "latin-1"
            )
    return headers


def _stream_part_content(src, delim, dst):
    """Copy one part's content (up to the CRLF+delimiter) into dst.

    dst may be None to skip the part.  Returns True when the terminating
    delimiter was found; bytes past it are pushed back onto src.  Only a
    small tail of the stream is ever held in memory.
    """
    tail = b"\r\n" + delim
    pending = b""
    start = 0
    while True:
        idx = pending.find(tail, start)
        if idx >= 0:
            need = idx + len(tail) + 2
            while len(pending) < need:
                data = src.read(E.CHUNK)
                if not data:
                    break
                pending += data
            follow = pending[idx + len(tail): idx + len(tail) + 2]
            if follow in (b"\r\n", b"--"):
                if dst is not None:
                    dst.write(pending[:idx])
                src.buf = pending[idx + len(tail):] + src.buf
                return True
            start = idx + 2  # boundary-like bytes inside the content
            continue
        keep = len(tail) + 2
        if len(pending) > keep:
            cut = len(pending) - keep
            if dst is not None:
                dst.write(pending[:cut])
            pending = pending[cut:]
            start = 0
        data = src.read(E.CHUNK)
        if not data:
            return False
        pending += data


def _extract_multipart_file(body_path, boundary, out_path):
    """Stream the first file part of a multipart/form-data body to out_path.

    The body stays on disk; only small chunks are held in memory, so a
    bundle with a 32 MiB section does not move the process RSS.
    """
    delim = b"--" + boundary
    with open(body_path, "rb") as raw:
        src = _PushbackReader(raw)
        if not _skip_to_delimiter(src, delim):
            raise ValueError("malformed multipart upload")
        while True:
            marker = src.read(2)
            if marker == b"--":
                break  # closing delimiter, no more parts
            if marker != b"\r\n":
                raise ValueError("malformed multipart upload")
            headers = _read_part_headers(src)
            disposition = headers.get("content-disposition", "")
            if "filename=" in disposition:
                with open(out_path, "wb") as dst:
                    if not _stream_part_content(src, delim, dst):
                        raise ValueError("multipart part could not be decoded")
                return
            if not _stream_part_content(src, delim, None):
                raise ValueError("malformed multipart upload")
    raise ValueError("multipart upload contains no file")


def _load_modules(ids):
    modules = []
    for mid in ids:
        info = STATE.modules.get(mid)
        if info is None:
            raise ValueError("unknown module id %r" % mid)
        path = info["path"]
        with open(path, "rb") as fh:
            if fh.read(4) != E.ELF_MAGIC:
                raise E.PackError(
                    "bad ELF magic",
                    offset=0,
                    module=info["name"],
                    kind="bad_magic",
                )
        modules.append(E.load_module(path, mid, info["name"]))
    return modules


def _parse_ids(payload):
    ids = payload.get("modules")
    if ids is None:
        ids = payload.get("module_ids")
    if not isinstance(ids, list) or not ids:
        raise ValueError("select at least one .o module")
    clean = []
    for mid in ids:
        if not isinstance(mid, str):
            raise ValueError("module ids must be strings")
        clean.append(mid)
    return clean


def public_result(result):
    """Strip internal side-channels before sending JSON to the browser."""
    out = {k: v for k, v in result.items() if not k.startswith("_") and k != "patches"}
    return out


def run_preflight(payload):
    ids = _parse_ids(payload)
    try:
        host = parse_host(payload)
    except ValueError as exc:
        return 400, {"ok": False, "errors": [{"reason": str(exc), "kind": "host"}]}
    try:
        modules = _load_modules(ids)
    except E.PackError as exc:
        with STATE.lock:
            STATE.last_result = {"ok": False, "errors": [exc.as_dict()], "modules": ids}
        return 400, STATE.last_result
    except ValueError as exc:
        with STATE.lock:
            STATE.last_result = {"ok": False, "errors": [{"reason": str(exc)}]}
        return 400, STATE.last_result
    result = L.link(modules, host)
    result["module_ids"] = ids
    if result["ok"]:
        # only a successful preflight marks modules as in use; a rejected
        # attempt leaves the previous selection state untouched.
        with STATE.lock:
            STATE.in_use = list(ids)
    with STATE.lock:
        STATE.last_result = public_result(result)
        if result["ok"]:
            STATE.last_success = STATE.last_result
    return (200 if result["ok"] else 422), result


def _compare_with_preflight(report, last):
    """True/False when a previous successful preflight exists, else None.

    The bundle must reproduce exactly the section virtual addresses and
    post-relocation digests of that preflight (same host windows, same
    module set, same order).  Sections are compared in order, so modules
    and sections that share names are still checked one by one.
    """
    if not last or not last.get("ok"):
        return None
    host = report.get("host") or {}
    prev_host = last.get("host") or {}
    if (
        list(host.get("code") or []) != list(prev_host.get("code") or [])
        or list(host.get("data") or []) != list(prev_host.get("data") or [])
        or dict(host.get("symbols") or {}) != dict(prev_host.get("symbols") or {})
    ):
        return False
    prev_mods = [m["name"] for m in last.get("modules") or []]
    bundle_mods = [m["name"] for m in report.get("modules") or []]
    if prev_mods != bundle_mods:
        return False
    prev_secs = last.get("sections") or []
    rows = report.get("sections") or []
    if len(prev_secs) != len(rows):
        return False
    for prev, row in zip(prev_secs, rows):
        if (
            prev.get("module") != row.get("module")
            or prev.get("name") != row.get("section")
            or prev.get("vaddr") != row.get("vaddr")
            or prev.get("digest") != row.get("digest")
            or not row.get("match")
        ):
            return False
    return True


class Handler(BaseHTTPRequestHandler):
    server_version = "GSB/1.0"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        if os.environ.get("GSB_QUIET"):
            return
        super().log_message(fmt, *args)

    # ---- helpers -----------------------------------------------------
    def _send_json(self, code, obj):
        body = json.dumps(obj, ensure_ascii=False, default=_json_default).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _send_file(self, code, path, ctype, download_name=None):
        size = os.path.getsize(path)
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(size))
        if download_name:
            self.send_header(
                "Content-Disposition", 'attachment; filename="%s"' % download_name
            )
        self.end_headers()
        with open(path, "rb") as fh:
            shutil.copyfileobj(fh, self.wfile, 256 * 1024)

    def _read_body(self, limit=MAX_UPLOAD):
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0:
            raise ValueError("empty request body")
        if length > limit:
            raise ValueError("upload too large (%d bytes)" % length)
        return length

    # ---- routes ------------------------------------------------------
    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)
        try:
            if path == "/" or path == "/index.html":
                self._send_file(
                    200, os.path.join(STATIC_DIR, "index.html"), "text/html; charset=utf-8"
                )
                return
            if path == "/api/samples":
                self._send_json(200, {"samples": self._sample_list()})
                return
            if path.startswith("/api/samples/") and path.endswith("/download"):
                sid = unquote(path[len("/api/samples/"): -len("/download")])
                info = self._sample_by_id(sid)
                if info is None:
                    self._send_json(404, {"error": "unknown sample"})
                    return
                self._send_file(
                    200, info["path"], "application/octet-stream", info["name"]
                )
                return
            if path == "/api/modules":
                with STATE.lock:
                    mods = [STATE.module_info(m) for m in STATE.order]
                self._send_json(200, {"modules": mods, "in_use": list(STATE.in_use)})
                return
            if path == "/api/last":
                st = STATE.snapshot()
                self._send_json(
                    200,
                    {
                        "result": st["last_result"],
                        "pack_failures": st["pack_failures"],
                        "in_use": st["in_use"],
                    },
                )
                return
            if path == "/api/health":
                self._send_json(200, {"ok": True, "pid": os.getpid()})
                return
            if path.startswith("/static/"):
                name = path[len("/static/"):]
                if "/" in name or name.startswith("."):
                    self._send_json(404, {"error": "not found"})
                    return
                full = os.path.join(STATIC_DIR, name)
                if not os.path.isfile(full):
                    self._send_json(404, {"error": "not found"})
                    return
                ctype = {
                    ".js": "text/javascript; charset=utf-8",
                    ".css": "text/css; charset=utf-8",
                    ".svg": "image/svg+xml",
                }.get(os.path.splitext(name)[1], "application/octet-stream")
                self._send_file(200, full, ctype)
                return
            self._send_json(404, {"error": "not found"})
        except BrokenPipeError:
            pass
        except Exception as exc:  # keep the process alive, report the failure
            self._safe_error(exc)

    def _sample_list(self):
        out = []
        for info in STATE.samples:
            sid = STATE.sample_ids[info["id"]]
            out.append(
                {
                    "id": sid,
                    "sample_id": info["id"],
                    "name": info["name"],
                    "description": info.get("description", ""),
                    "valid": info["valid"],
                    "expect": info.get("expect"),
                    "download": "/api/samples/%s/download" % info["id"],
                }
            )
        return out

    def _sample_by_id(self, sid):
        for info in STATE.samples:
            if info["id"] == sid:
                return info
        return None

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)
        try:
            if path == "/api/upload":
                self._handle_upload(qs)
                return
            if path in ("/api/preflight", "/api/pack"):
                payload = self._read_json()
                code, result = run_preflight(payload)
                if path == "/api/preflight" or not result.get("ok"):
                    self._send_json(code, public_result(result))
                    return
                self._handle_pack(result, payload)
                return
            if path == "/api/bundle/verify":
                self._handle_bundle_verify()
                return
            self._send_json(404, {"error": "not found"})
        except BrokenPipeError:
            pass
        except ValueError as exc:
            self._send_json(400, {"ok": False, "errors": [{"reason": str(exc)}]})
        except E.PackError as exc:
            self._send_json(400, {"ok": False, "errors": [exc.as_dict()]})
        except Exception as exc:
            self._safe_error(exc)

    def do_DELETE(self):
        path = urlparse(self.path).path
        try:
            if path.startswith("/api/modules/"):
                mid = unquote(path[len("/api/modules/"):])
                with STATE.lock:
                    info = STATE.modules.get(mid)
                    if info is None:
                        self._send_json(404, {"error": "unknown module"})
                        return
                    if mid in STATE.in_use:
                        self._send_json(
                            409,
                            {
                                "error": "module %r is currently selected; "
                                "deselect it before deleting" % info["name"]
                            },
                        )
                        return
                    if info["source"] == "sample":
                        self._send_json(403, {"error": "built-in samples cannot be deleted"})
                        return
                    self.modules.pop(mid, None)
                    if mid in STATE.order:
                        STATE.order.remove(mid)
                    try:
                        os.unlink(info["path"])
                    except OSError:
                        pass
                self._send_json(200, {"ok": True})
                return
            self._send_json(404, {"error": "not found"})
        except Exception as exc:
            self._safe_error(exc)

    def _safe_error(self, exc):
        try:
            self._send_json(
                500,
                {
                    "ok": False,
                    "errors": [{"reason": "%s: %s" % (type(exc).__name__, exc)}],
                },
            )
        except Exception:
            pass

    def _read_json(self):
        length = self._read_body()
        raw = self.rfile.read(length)
        try:
            payload = json.loads(raw.decode("utf-8"))
        except Exception:
            raise ValueError("request body must be JSON")
        if not isinstance(payload, dict):
            raise ValueError("request body must be a JSON object")
        return payload

    def _handle_upload(self, qs):
        length = self._read_body()
        name = (qs.get("name") or ["module.o"])[0]
        name = os.path.basename(name) or "module.o"
        tmpdir = tempfile.mkdtemp(prefix="gsb-upload-")
        tmp = os.path.join(tmpdir, name)
        left = length
        with open(tmp, "wb") as fh:
            while left:
                chunk = self.rfile.read(min(256 * 1024, left))
                if not chunk:
                    raise ValueError("upload body ended early")
                fh.write(chunk)
                left -= len(chunk)
        mid = "up:" + uuid.uuid4().hex
        with STATE.lock:
            STATE.modules[mid] = {
                "id": mid,
                "name": name,
                "path": tmp,
                "size": length,
                "source": "upload",
                "valid": True,
            }
            STATE.order.append(mid)
        self._send_json(
            200,
            {
                "ok": True,
                "module": (STATE.module_info(mid) if mid else None),
                "module_id": mid,
                "size": length,
            },
        )

    def _stream_request_body(self, path, length):
        """Write the request body to path in small chunks (never in memory)."""
        left = length
        with open(path, "wb") as fh:
            while left:
                chunk = self.rfile.read(min(E.CHUNK, left))
                if not chunk:
                    raise ValueError("request body ended early")
                fh.write(chunk)
                left -= len(chunk)

    def _handle_bundle_verify(self):
        ctype = self.headers.get("Content-Type") or ""
        length = self._read_body()
        tmpdir = tempfile.mkdtemp(prefix="gsb-bundle-")
        try:
            body_path = os.path.join(tmpdir, "body.bin")
            self._stream_request_body(body_path, length)
            path = body_path
            if "multipart/form-data" in ctype:
                boundary = _multipart_boundary(ctype)
                if boundary is None:
                    raise ValueError("malformed multipart upload")
                path = os.path.join(tmpdir, "bundle.o")
                _extract_multipart_file(body_path, boundary, path)
                try:
                    os.unlink(body_path)
                except OSError:
                    pass
            try:
                report = P.verify_bundle(path)
            except E.PackError as exc:
                self._send_json(
                    422, {"ok": False, "errors": [exc.as_dict()], "mismatches": []}
                )
                return
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)
        with STATE.lock:
            # compare against the most recent *successful* preflight; a
            # later rejected attempt (bad magic, ...) must not erase it.
            last = STATE.last_success
        report["preflight"] = last
        report["preflight_match"] = _compare_with_preflight(report, last)
        report["self_consistent"] = bool(report.get("ok"))
        report["accepted"] = bool(
            report.get("ok") and report["preflight_match"] is not False
        )
        self._send_json(200, report)

    def _handle_pack(self, result, payload):
        out_path = os.path.join(tempfile.mkdtemp(prefix="gsb-pack-"), "bundle.o")
        try:
            P.pack_bundle(result, payload, out_path, STATE.modules)
        except E.PackError as exc:
            STATE.pack_failures.append(exc.as_dict())
            self._send_json(422, {"ok": False, "errors": [exc.as_dict()]})
            return
        STATE.last_bundle = out_path
        self._send_file(
            200,
            out_path,
            "application/octet-stream",
            "bundle-%s.o" % uuid.uuid4().hex[:8],
        )


def main():
    port = int(os.environ.get("PORT", "8000"))
    host = os.environ.get("HOST", "0.0.0.0")
    httpd = ThreadingHTTPServer((host, port), Handler)
    print("GSB packer listening on http://%s:%d" % (host, port), flush=True)
    httpd.serve_forever()


if __name__ == "__main__":
    main()
