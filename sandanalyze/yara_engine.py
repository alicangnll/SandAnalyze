"""YARA rule manager, multi-format archive extractor (ZIP/RAR/TAR.GZ/TAR.BZ2/7Z), and scanner.

Uses `yara-python` when installed and provides a clean pure-Python fallback parser
for basic text/hex YARA rules when `yara-python` is not available.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import time
import urllib.parse
import zipfile
from typing import Any

import requests

try:
    import yara  # type: ignore

    # Without yara-python, the project's `yara/` rules directory imports as an empty namespace package.
    yara.compile
except (ImportError, AttributeError):
    yara = None


YARA_EXTS = (".yar", ".yara")
ARCHIVE_EXTS = (".zip", ".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.bz", ".tar.xz", ".tar", ".7z", ".rar")


def _sanitize_name(name: str) -> str:
    clean = re.sub(r"[^a-zA-Z0-9._-]+", "_", name).strip("._")
    return clean or f"rules_{int(time.time())}"


def _is_yara_file(name: str) -> bool:
    return name.lower().endswith(YARA_EXTS) and not os.path.basename(name).startswith(".")


_MAX_EXTRACTED_BYTES = 512 * 1024 * 1024  # total uncompressed output of one imported archive
_MAX_ARCHIVE_MEMBERS = 20000
_MAX_ARCHIVE_DOWNLOAD = 150 * 1024 * 1024


def _is_within(base: str, target: str) -> bool:
    """True only when `target` is inside `base` (separator-aware, symlink-resolved)."""
    base_real = os.path.realpath(base)
    try:
        return os.path.commonpath([base_real, os.path.realpath(target)]) == base_real
    except ValueError:
        return False


class _ExtractionBudget:
    """Caps the uncompressed output of an archive while it is being extracted."""

    def __init__(self) -> None:
        self.bytes_left = _MAX_EXTRACTED_BYTES
        self.members_left = _MAX_ARCHIVE_MEMBERS

    def member(self) -> None:
        self.members_left -= 1
        if self.members_left < 0:
            raise ValueError(f"Archive has more than {_MAX_ARCHIVE_MEMBERS} members")

    def copy(self, src_f: Any, dst_f: Any) -> None:
        while True:
            chunk = src_f.read(1024 * 1024)
            if not chunk:
                return
            self.bytes_left -= len(chunk)
            if self.bytes_left < 0:
                raise ValueError(f"Archive expands beyond {_MAX_EXTRACTED_BYTES // (1024 * 1024)} MB")
            dst_f.write(chunk)


def _sanitize_name(name: str) -> str:
    clean = re.sub(r"[^a-zA-Z0-9._-]+", "_", name).strip("._")
    return clean or f"rules_{int(time.time())}"


def _is_yara_file(name: str) -> bool:
    return name.lower().endswith(YARA_EXTS) and not os.path.basename(name).startswith(".")


def _collect_yara_files(src_dir: str, dst_dir: str) -> int:
    """Copy only .yar/.yara files from extracted temp dir into dst_dir safely."""
    os.makedirs(dst_dir, exist_ok=True)
    count = 0
    for root, _, files in os.walk(src_dir):
        for fname in files:
            if not _is_yara_file(fname):
                continue
            src = os.path.join(root, fname)
            rel = os.path.relpath(src, src_dir)
            # Flatten deep archive prefixes while avoiding collisions
            parts = [p for p in rel.replace("\\", "/").split("/") if p and p not in (".", "..")]
            safe_rel = os.path.join(*parts) if parts else fname
            dst = os.path.abspath(os.path.join(dst_dir, safe_rel))
            if not _is_within(dst_dir, dst):
                continue
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.copy2(src, dst)
            count += 1
    return count


def _run_extractor_capped(cmd: list[str], tmp_dir: str) -> bool:
    """Run an external extractor and kill it if it writes past the extraction budget."""
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except OSError:
        return False
    deadline = time.monotonic() + 120
    while proc.poll() is None:
        if time.monotonic() > deadline:
            proc.kill()
            raise RuntimeError("Archive extraction timed out")
        total = 0
        members = 0
        for root, _dirs, files in os.walk(tmp_dir):
            for fname in files:
                members += 1
                try:
                    total += os.lstat(os.path.join(root, fname)).st_size
                except OSError:
                    pass
        if total > _MAX_EXTRACTED_BYTES or members > _MAX_ARCHIVE_MEMBERS:
            proc.kill()
            proc.wait(timeout=10)
            raise ValueError(f"Archive expands beyond the extraction limit ({_MAX_EXTRACTED_BYTES // (1024 * 1024)} MB)")
        time.sleep(0.5)
    return proc.returncode == 0


def _extract_archive_to_temp(archive_path: str, filename: str, tmp_dir: str) -> None:
    low = filename.lower()
    budget = _ExtractionBudget()

    if low.endswith(".zip"):
        with zipfile.ZipFile(archive_path, "r") as zf:
            members = zf.infolist()
            if len(members) > _MAX_ARCHIVE_MEMBERS:
                raise ValueError(f"Archive has more than {_MAX_ARCHIVE_MEMBERS} members")
            for member in members:
                if member.is_dir():
                    continue
                budget.member()
                target = os.path.abspath(os.path.join(tmp_dir, member.filename))
                if not _is_within(tmp_dir, target):
                    continue
                os.makedirs(os.path.dirname(target), exist_ok=True)
                with zf.open(member) as src_f, open(target, "wb") as dst_f:
                    budget.copy(src_f, dst_f)
        return

    if low.endswith((".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.bz", ".tar.xz", ".tar")):
        with tarfile.open(archive_path, "r:*") as tf:
            while True:
                try:
                    member = tf.next()
                except (tarfile.ReadError, EOFError, OSError):
                    break
                if member is None:
                    break
                budget.member()
                if not member.isfile():
                    continue
                target = os.path.abspath(os.path.join(tmp_dir, member.name))
                if not _is_within(tmp_dir, target):
                    continue
                os.makedirs(os.path.dirname(target), exist_ok=True)
                extracted = tf.extractfile(member)
                if extracted is not None:
                    with extracted, open(target, "wb") as dst_f:
                        budget.copy(extracted, dst_f)
        return

    if low.endswith(".7z"):
        for cmd in (
            ["7z", "x", "-y", f"-o{tmp_dir}", "--", archive_path],
            ["7zz", "x", "-y", f"-o{tmp_dir}", "--", archive_path],
            ["tar", "-xf", archive_path, "-C", tmp_dir],
        ):
            if shutil.which(cmd[0]):
                if _run_extractor_capped(cmd, tmp_dir):
                    return
        raise RuntimeError("Cannot extract .7z archive: install 7z (p7zip).")

    if low.endswith(".rar"):
        for cmd in (
            ["unrar", "x", "-o+", archive_path, tmp_dir + os.sep],
            ["unar", "-f", "-o", tmp_dir, archive_path],
            ["7z", "x", "-y", f"-o{tmp_dir}", "--", archive_path],
            ["tar", "-xf", archive_path, "-C", tmp_dir],
        ):
            if shutil.which(cmd[0]):
                if _run_extractor_capped(cmd, tmp_dir):
                    return
        raise RuntimeError("Cannot extract .rar archive: install unrar, unar, or 7z.")

    raise ValueError(f"Unsupported archive format: {filename}")


# ---------------------------------------------------------------------------
# Pure-Python Fallback YARA Matcher (used when `yara-python` is not installed)
# ---------------------------------------------------------------------------
RULE_BLOCK_RE = re.compile(r"rule\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?::\s*([^{]+))?\{(.*?)\n\}", re.DOTALL)
STRING_DEF_RE = re.compile(r'\$(\w+)\s*=\s*(?:"((?:\\.|[^"\\])*)"|\{([0-9A-Fa-f?\s]+)\})([^\n]*)')
META_DEF_RE = re.compile(r'(\w+)\s*=\s*"((?:\\.|[^"\\])*)"')


def _hex_pattern_to_regex(hex_str: str) -> bytes | None:
    tokens = hex_str.strip().split()
    if not tokens:
        return None
    parts: list[bytes] = []
    for tok in tokens:
        if tok == "??":
            parts.append(b".")
        elif len(tok) == 2 and all(c in "0123456789abcdefABCDEF" for c in tok):
            parts.append(re.escape(bytes.fromhex(tok)))
        else:
            return None
    return b"".join(parts)


def _fallback_scan_file(rule_path: str, rel_name: str, data: bytes) -> list[dict[str, Any]]:
    try:
        with open(rule_path, "r", encoding="utf-8", errors="ignore") as fh:
            src = fh.read()
    except OSError:
        return []

    matches: list[dict[str, Any]] = []
    for m in RULE_BLOCK_RE.finditer(src):
        rule_name = m.group(1)
        tags = [t.strip() for t in (m.group(2) or "").split() if t.strip()]
        body = m.group(3)

        meta: dict[str, str] = {}
        meta_sec = re.search(r"meta\s*:(.*?)(?:strings\s*:|condition\s*:)", body, re.DOTALL)
        if meta_sec:
            for km in META_DEF_RE.finditer(meta_sec.group(1)):
                meta[km.group(1)] = km.group(2)

        cond_sec = re.search(r"condition\s*:(.*)$", body, re.DOTALL)
        cond_text = (cond_sec.group(1).strip() if cond_sec else "any of them").lower()

        str_sec = re.search(r"strings\s*:(.*?)condition\s*:", body, re.DOTALL)
        matched_strings: list[dict[str, Any]] = []
        matched_ids: set[str] = set()
        total_defs = 0

        if str_sec:
            for sm in STRING_DEF_RE.finditer(str_sec.group(1)):
                total_defs += 1
                sid = f"${sm.group(1)}"
                txt, hx, mods = sm.group(2), sm.group(3), (sm.group(4) or "").lower()
                hit_offset: int | None = None
                hit_preview = ""

                if txt is not None:
                    raw_s = txt.encode("utf-8", errors="ignore").decode("unicode_escape", errors="ignore").encode("latin1", errors="ignore")
                    flags = re.IGNORECASE if "nocase" in mods else 0
                    variants = [raw_s]
                    if "wide" in mods:
                        variants.append(raw_s.decode("latin1").encode("utf-16le"))
                    for v in variants:
                        if not v:
                            continue
                        mm = re.search(re.escape(v), data, flags)
                        if mm:
                            hit_offset = mm.start()
                            hit_preview = txt[:60]
                            break
                elif hx is not None:
                    pat = _hex_pattern_to_regex(hx)
                    if pat:
                        mm = re.search(pat, data, re.DOTALL)
                        if mm:
                            hit_offset = mm.start()
                            hit_preview = "{" + hx.strip()[:48] + "}"

                if hit_offset is not None:
                    matched_ids.add(sid)
                    matched_strings.append({"id": sid, "offset": f"0x{hit_offset:x}", "preview": hit_preview})

        if total_defs == 0:
            continue

        is_hit = False
        if "all of them" in cond_text:
            is_hit = len(matched_ids) == total_defs
        elif "any of them" in cond_text:
            is_hit = len(matched_ids) > 0
        else:
            num_m = re.search(r"(\d+)\s+of\s+them", cond_text)
            if num_m:
                is_hit = len(matched_ids) >= int(num_m.group(1))
            elif " and " in cond_text:
                req = set(re.findall(r"\$\w+", cond_text))
                is_hit = bool(req) and req.issubset(matched_ids)
            else:
                is_hit = len(matched_ids) > 0

        if is_hit:
            matches.append(
                {
                    "rule": rule_name,
                    "file": rel_name,
                    "tags": tags,
                    "meta": meta,
                    "strings": matched_strings[:20],
                }
            )
    return matches


class YaraManager:
    def __init__(self, project_root: str) -> None:
        self.project_root = os.path.abspath(project_root)
        self.yara_dir = os.path.join(self.project_root, "yara")
        os.makedirs(self.yara_dir, exist_ok=True)

    def get_status(self) -> dict[str, Any]:
        files = self.list_rules()
        return {
            "engine": "yara-python" if yara is not None else "builtin-fallback",
            "yara_python_installed": yara is not None,
            "yara_dir": os.path.relpath(self.yara_dir, self.project_root),
            "rule_file_count": len(files),
        }

    def list_rules(self) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        if not os.path.isdir(self.yara_dir):
            return results
        for root, _, files in os.walk(self.yara_dir):
            for fname in sorted(files):
                if not _is_yara_file(fname):
                    continue
                full = os.path.join(root, fname)
                rel = os.path.relpath(full, self.yara_dir).replace("\\", "/")
                stat = os.stat(full)
                results.append({"name": rel, "size": stat.st_size, "modified": stat.st_mtime})
        results.sort(key=lambda x: x["name"])
        return results

    def import_file(self, src_path: str, original_name: str) -> dict[str, Any]:
        low = original_name.lower()
        if _is_yara_file(original_name):
            safe = _sanitize_name(os.path.basename(original_name))
            dst = os.path.join(self.yara_dir, safe)
            shutil.copy2(src_path, dst)
            return {"imported": 1, "target": safe}

        if low.endswith(ARCHIVE_EXTS):
            base_folder = _sanitize_name(re.sub(r"\.(tar\.gz|tar\.bz2|tar\.bz|tar\.xz|tgz|tbz2|zip|7z|rar|tar)$", "", original_name, flags=re.I))
            dst_dir = os.path.join(self.yara_dir, base_folder)
            with tempfile.TemporaryDirectory(prefix="sandanalyze_yara_") as tmp:
                _extract_archive_to_temp(src_path, original_name, tmp)
                count = _collect_yara_files(tmp, dst_dir)
            if count == 0:
                shutil.rmtree(dst_dir, ignore_errors=True)
                raise ValueError("Archive extracted cleanly, but contained no .yar or .yara files.")
            return {"imported": count, "target": base_folder}

        raise ValueError("Unsupported file type. Supported: .yar, .yara, .zip, .tar.gz, .tar.bz2, .7z, .rar")

    def fetch_from_url(self, url: str) -> dict[str, Any]:
        """Download a rule archive from a public HTTPS host only (no private/loopback targets, no blind redirects)."""
        import ipaddress
        import socket

        current = url.strip()
        resp = None
        for _hop in range(4):
            parsed = urllib.parse.urlparse(current)
            host = parsed.hostname or ""
            if parsed.scheme != "https" or not host or parsed.username or parsed.password:
                raise ValueError("URL must be a public https:// address without embedded credentials")
            try:
                infos = socket.getaddrinfo(host, parsed.port or 443, proto=socket.IPPROTO_TCP)
            except OSError as exc:
                raise ValueError(f"Cannot resolve {host}: {exc.__class__.__name__}") from None
            for info in infos:
                ip = ipaddress.ip_address(info[4][0])
                if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast or ip.is_unspecified:
                    raise ValueError("Refusing to fetch from a private, loopback or link-local address")
            if resp is not None:
                resp.close()
            resp = requests.get(current, timeout=45, stream=True, allow_redirects=False)
            if resp.is_redirect or resp.is_permanent_redirect:
                nxt = resp.headers.get("Location", "")
                resp.close()
                resp = None
                current = urllib.parse.urljoin(current, nxt)
                continue
            break
        if resp is None:
            raise ValueError("Too many redirects")

        resp.raise_for_status()
        fname = os.path.basename(urllib.parse.urlparse(current).path) or "yara_rules.zip"

        # Infer filename from Content-Disposition if needed
        cd = resp.headers.get("Content-Disposition", "")
        cd_m = re.search(r'filename="?([^";]+)"?', cd)
        if cd_m:
            fname = cd_m.group(1)

        with tempfile.TemporaryDirectory(prefix="sandanalyze_dl_") as tmp:
            dl_path = os.path.join(tmp, _sanitize_name(fname))
            total = 0
            with open(dl_path, "wb") as f:
                for chunk in resp.iter_content(chunk_size=65536):
                    total += len(chunk)
                    if total > _MAX_ARCHIVE_DOWNLOAD:
                        raise ValueError(f"Remote archive exceeds {_MAX_ARCHIVE_DOWNLOAD // (1024 * 1024)} MB limit.")
                    f.write(chunk)
            return self.import_file(dl_path, fname)

    def delete_rule(self, rel_path: str) -> bool:
        full = os.path.abspath(os.path.join(self.yara_dir, rel_path))
        if full == os.path.abspath(self.yara_dir) or not _is_within(self.yara_dir, full):
            raise ValueError("Invalid rule path")
        if os.path.islink(full):
            os.remove(full)
            return True
        if os.path.isfile(full):
            os.remove(full)
            return True
        if os.path.isdir(full):
            shutil.rmtree(full)
            return True
        return False

    def scan_binary(self, binary_path: str) -> dict[str, Any]:
        if not os.path.isfile(binary_path):
            raise FileNotFoundError(f"Binary not found: {binary_path}")

        t0 = time.time()
        rule_files = self.list_rules()
        matches: list[dict[str, Any]] = []
        compile_errors: list[str] = []

        if yara is not None:
            for rf in rule_files:
                full = os.path.join(self.yara_dir, rf["name"])
                try:
                    compiled = yara.compile(filepath=full)
                    hits = compiled.match(filepath=binary_path, timeout=15)
                    for h in hits:
                        str_list = []
                        for sm in getattr(h, "strings", [])[:20]:
                            if hasattr(sm, "instances"):
                                for inst in sm.instances[:4]:
                                    str_list.append(
                                        {
                                            "id": sm.identifier,
                                            "offset": f"0x{inst.offset:x}",
                                            "preview": repr(inst.matched_data[:48]),
                                        }
                                    )
                            elif isinstance(sm, tuple) and len(sm) >= 3:
                                str_list.append({"id": sm[1], "offset": f"0x{sm[0]:x}", "preview": repr(sm[2][:48])})
                        matches.append(
                            {
                                "rule": h.rule,
                                "file": rf["name"],
                                "tags": list(getattr(h, "tags", [])),
                                "meta": dict(getattr(h, "meta", {})),
                                "strings": str_list,
                            }
                        )
                except Exception as exc:
                    compile_errors.append(f"{rf['name']}: {exc}")
        else:
            with open(binary_path, "rb") as bf:
                data = bf.read()
            for rf in rule_files:
                full = os.path.join(self.yara_dir, rf["name"])
                matches.extend(_fallback_scan_file(full, rf["name"], data))

        return {
            "filename": os.path.basename(binary_path),
            "engine": "yara-python" if yara is not None else "builtin-fallback",
            "scanned_files": len(rule_files),
            "match_count": len(matches),
            "compile_errors_count": len(compile_errors),
            "compile_errors": compile_errors[:25],
            "elapsed_ms": round((time.time() - t0) * 1000, 1),
            "matches": matches,
        }
