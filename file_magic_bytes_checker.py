"""file-magic-bytes-checker: check that each file's magic bytes match its extension and catch executables in disguise."""
from __future__ import annotations

import argparse
import json
import os
import struct
import sys
from dataclasses import dataclass
from typing import Callable

__version__ = "0.1.0"

HEAD_BYTES = 512
EXEC_KINDS = {"executable", "script"}


@dataclass(frozen=True)
class Sig:
    name: str
    kind: str
    exts: frozenset[str]
    test: Callable[[bytes], bool]


def at(offset: int, magic: bytes) -> Callable[[bytes], bool]:
    return lambda h: h[offset:offset + len(magic)] == magic


def _ftyp(h: bytes) -> bool:
    return h[4:8] == b"ftyp"


def _java_class(h: bytes) -> bool:
    return h[:4] == b"\xca\xfe\xba\xbe" and len(h) >= 8 and struct.unpack(">I", h[4:8])[0] >= 45


def _macho_fat(h: bytes) -> bool:
    return h[:4] == b"\xca\xfe\xba\xbe" and len(h) >= 8 and 0 < struct.unpack(">I", h[4:8])[0] < 20


def _mp3_frame(h: bytes) -> bool:
    return len(h) >= 2 and h[0] == 0xFF and h[1] in (0xFB, 0xF3, 0xF2, 0xFA)


def _riff(kind: bytes) -> Callable[[bytes], bool]:
    return lambda h: h[:4] == b"RIFF" and h[8:12] == kind


def _ico(h: bytes) -> bool:
    return h[:4] in (b"\x00\x00\x01\x00", b"\x00\x00\x02\x00") and len(h) >= 6 and 0 < h[4] + (h[5] << 8) < 64


def _bmp(h: bytes) -> bool:
    return h[:2] == b"BM" and len(h) >= 14 and h[6:10] == b"\x00\x00\x00\x00"


def E(*exts: str) -> frozenset[str]:
    return frozenset(exts)


ZIP_EXTS = E(".zip", ".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp", ".jar", ".war", ".apk", ".aab",
             ".epub", ".whl", ".xpi", ".vsix", ".ipa", ".nupkg", ".kmz", ".3mf")
SCRIPT_EXTS = E("", ".sh", ".bash", ".zsh", ".ksh", ".py", ".pl", ".rb", ".js", ".mjs", ".php", ".cgi",
                ".command", ".tcl", ".lua", ".r", ".awk")

# Order matters: more specific signatures first.
SIGNATURES: list[Sig] = [
    Sig("PNG image", "image", E(".png", ".apng"), at(0, b"\x89PNG\r\n\x1a\n")),
    Sig("JPEG image", "image", E(".jpg", ".jpeg", ".jpe", ".jfif"), at(0, b"\xff\xd8\xff")),
    Sig("GIF image", "image", E(".gif"), lambda h: h[:6] in (b"GIF87a", b"GIF89a")),
    Sig("WEBP image", "image", E(".webp"), _riff(b"WEBP")),
    Sig("BMP image", "image", E(".bmp", ".dib"), _bmp),
    Sig("ICO icon", "image", E(".ico", ".cur"), _ico),
    Sig("TIFF image", "image", E(".tif", ".tiff", ".dng"), lambda h: h[:4] in (b"II*\x00", b"MM\x00*")),
    Sig("PDF document", "document", E(".pdf", ".ai"), lambda h: b"%PDF-" in h[:1024]),
    Sig("RTF document", "document", E(".rtf", ".doc"), at(0, b"{\\rtf")),
    Sig("OLE compound file (old Office, MSI)", "document", E(".doc", ".xls", ".ppt", ".msg", ".msi", ".vsd", ".pub"),
        at(0, b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1")),
    Sig("SQLite database", "database", E(".sqlite", ".sqlite3", ".db", ".db3"), at(0, b"SQLite format 3\x00")),
    Sig("ZIP container (zip, Office, jar, apk)", "archive", ZIP_EXTS, lambda h: h[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")),
    Sig("GZIP data", "archive", E(".gz", ".tgz", ".gzip", ".svgz"), at(0, b"\x1f\x8b")),
    Sig("BZIP2 data", "archive", E(".bz2", ".tbz2", ".tbz"), lambda h: h[:3] == b"BZh" and h[3:4].isdigit()),
    Sig("XZ data", "archive", E(".xz", ".txz"), at(0, b"\xfd7zXZ\x00")),
    Sig("Zstandard data", "archive", E(".zst", ".tzst"), at(0, b"\x28\xb5\x2f\xfd")),
    Sig("7-Zip archive", "archive", E(".7z"), at(0, b"7z\xbc\xaf\x27\x1c")),
    Sig("RAR archive", "archive", E(".rar"), at(0, b"Rar!\x1a\x07")),
    Sig("TAR archive", "archive", E(".tar"), at(257, b"ustar")),
    Sig("MP4/QuickTime video (ftyp)", "media", E(".mp4", ".m4v", ".m4a", ".mov", ".3gp", ".3g2", ".heic", ".heif", ".avif"), _ftyp),
    Sig("MP3 audio", "media", E(".mp3"), lambda h: h[:3] == b"ID3" or _mp3_frame(h)),
    Sig("OGG media", "media", E(".ogg", ".oga", ".ogv", ".opus", ".spx"), at(0, b"OggS")),
    Sig("FLAC audio", "media", E(".flac"), at(0, b"fLaC")),
    Sig("WAV audio", "media", E(".wav"), _riff(b"WAVE")),
    Sig("AVI video", "media", E(".avi"), _riff(b"AVI ")),
    Sig("Windows PE executable (MZ)", "executable", E(".exe", ".dll", ".sys", ".scr", ".com", ".ocx", ".cpl", ".efi", ".drv", ".mui"), at(0, b"MZ")),
    Sig("ELF executable", "executable", E("", ".so", ".o", ".elf", ".bin", ".axf", ".ko", ".run", ".out", ".prx"), at(0, b"\x7fELF")),
    Sig("Mach-O executable", "executable", E("", ".dylib", ".bundle", ".o", ".so"),
        lambda h: h[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe")),
    Sig("Mach-O universal binary", "executable", E("", ".dylib", ".bundle"), _macho_fat),
    Sig("Java class file", "executable", E(".class"), _java_class),
    Sig("WebAssembly module", "executable", E(".wasm"), at(0, b"\x00asm")),
    Sig("Windows shortcut (LNK)", "executable", E(".lnk"), at(0, b"L\x00\x00\x00\x01\x14\x02\x00")),
    Sig("script with shebang", "script", SCRIPT_EXTS, at(0, b"#!")),
]

TEXT_EXTS = E(".txt", ".md", ".rst", ".csv", ".tsv", ".json", ".jsonl", ".xml", ".html", ".htm", ".css", ".js",
              ".mjs", ".ts", ".py", ".sh", ".yml", ".yaml", ".toml", ".ini", ".cfg", ".conf", ".log", ".svg",
              ".sql", ".env", ".properties", ".tex", ".srt", ".vtt", ".pem", ".crt", ".key", ".pub", ".asc",
              ".rb", ".pl", ".php", ".go", ".rs", ".c", ".h", ".cpp", ".java", ".kt", ".swift", ".bat", ".ps1")
BINARY_EXTS: dict[str, list[str]] = {}
for _s in SIGNATURES:
    for _e in _s.exts:
        if _e:
            BINARY_EXTS.setdefault(_e, []).append(_s.name)
RISKY_FINAL_EXTS = E(".exe", ".scr", ".com", ".bat", ".cmd", ".js", ".vbs", ".ps1", ".lnk", ".msi", ".jar", ".hta", ".pif")
DECOY_EXTS = E(".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".jpeg", ".png", ".gif", ".txt", ".mp4", ".zip", ".csv")
DOC_LIKE = {"image", "document", "media"}


def identify(head: bytes) -> Sig | None:
    for sig in SIGNATURES:
        if sig.test(head):
            return sig
    return None


def looks_like_text(head: bytes) -> bool:
    if not head or b"\x00" in head:
        return False
    try:
        head.decode("utf-8")
    except UnicodeDecodeError as exc:
        if exc.start < len(head) - 4:  # a multi-byte char cut at the end of the window is fine
            return False
    ok = sum(1 for b in head if b >= 32 or b in (9, 10, 12, 13))
    return ok / len(head) >= 0.95


def extension(path: str) -> str:
    base = os.path.basename(path)
    if base.startswith(".") and base.count(".") == 1:
        return ""
    return os.path.splitext(base)[1].lower()


def check_file(path: str) -> dict:
    """Return {path, status (OK|MISMATCH|UNKNOWN), dangerous, detected, expected, reason}."""
    with open(path, "rb") as fh:
        head = fh.read(HEAD_BYTES)
    ext = extension(path)
    sig = identify(head)
    expected = sorted(set(BINARY_EXTS.get(ext, [])) | ({"text"} if ext in TEXT_EXTS else set()))
    r = {"path": path, "extension": ext, "size": os.path.getsize(path), "expected": expected,
         "status": "OK", "dangerous": False, "detected": None, "reason": ""}
    if not head:
        r.update(status="UNKNOWN", reason="empty file")
        return r
    if sig:
        r["detected"] = sig.name
        if ext in sig.exts or (sig.kind == "script" and ext in TEXT_EXTS):
            r["reason"] = sig.name
        elif sig.kind in EXEC_KINDS:
            want = ", ".join(expected) if expected else f"no executable content for '{ext or '(none)'}'"
            r.update(status="MISMATCH", dangerous=True,
                     reason=f"{sig.name} disguised as {ext or 'a file with no extension'} (expected {want})")
        elif expected:
            r.update(status="MISMATCH", reason=f"expected {', '.join(expected)}, found {sig.name}")
        else:
            r["reason"] = f"{sig.name} (extension {ext or '(none)'} not checked)"
    elif looks_like_text(head):
        r["detected"] = "text"
        low = head.lower()
        if ext in TEXT_EXTS or ext not in BINARY_EXTS:
            r["reason"] = "text"
        else:
            active = any(tag in low for tag in (b"<?php", b"<script", b"<%@", b"<%="))
            r.update(status="MISMATCH", dangerous=active,
                     reason=f"expected {', '.join(expected)}, found text"
                     + (" with server or browser code in it" if active else
                        " (often an HTML error page saved under the wrong name)" if b"<html" in low or b"<!doctype" in low else ""))
    elif expected and expected != ["text"]:
        r.update(status="MISMATCH", reason=f"expected {', '.join(expected)}, found unrecognised binary data")
    else:
        r.update(status="UNKNOWN", reason="no known signature")

    parts = os.path.basename(path).lower().split(".")
    if len(parts) >= 3 and f".{parts[-2]}" in DECOY_EXTS and f".{parts[-1]}" in RISKY_FINAL_EXTS:
        r["dangerous"] = True
        r["reason"] += f"; double extension .{parts[-2]}.{parts[-1]} hides what the file really is"
    return r


def walk(paths: list[str], include_hidden: bool) -> list[str]:
    files: list[str] = []
    for p in paths:
        if os.path.islink(p):
            continue
        if os.path.isfile(p):
            files.append(p)
        elif os.path.isdir(p):
            for root, dirs, names in os.walk(p):
                dirs[:] = sorted(d for d in dirs if include_hidden or not d.startswith("."))
                for n in sorted(names):
                    full = os.path.join(root, n)
                    if (include_hidden or not n.startswith(".")) and os.path.isfile(full) and not os.path.islink(full):
                        files.append(full)
        else:
            raise FileNotFoundError(f"{p}: no such file or directory")
    return files


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="file-magic-bytes-checker", description=__doc__)
    p.add_argument("paths", nargs="+", help="files or folders to check (folders are walked, symlinks skipped)")
    p.add_argument("--only-mismatches", action="store_true", help="hide OK files")
    p.add_argument("--include-hidden", action="store_true", help="also check dot-files and dot-folders")
    p.add_argument("--json", action="store_true")
    p.add_argument("--version", action="version", version=__version__)
    a = p.parse_args(argv)
    try:
        results = [check_file(f) for f in walk(a.paths, a.include_hidden)]
    except OSError as exc:
        print(f"file-magic-bytes-checker: {exc}", file=sys.stderr)
        return 2
    counts = {s: sum(1 for r in results if r["status"] == s) for s in ("OK", "MISMATCH", "UNKNOWN")}
    danger = sum(1 for r in results if r["dangerous"])
    rank = {"MISMATCH": 1, "UNKNOWN": 2, "OK": 3}
    results.sort(key=lambda r: (not r["dangerous"], rank[r["status"]], r["path"]))
    shown = [r for r in results if not a.only_mismatches or r["status"] != "OK" or r["dangerous"]]
    if a.json:
        print(json.dumps({"summary": {"files": len(results), **counts, "dangerous": danger}, "results": shown}, indent=2))
    else:
        width = max([len(r["path"]) for r in shown] + [4])
        for r in shown:
            flag = "DANGER" if r["dangerous"] else ""
            print(f"{flag:<7}{r['status']:<9} {r['path']:<{width}}  {r['reason']}")
        print(f"\n{len(results)} files: {counts['OK']} OK, {counts['MISMATCH']} MISMATCH, "
              f"{counts['UNKNOWN']} UNKNOWN, {danger} dangerous")
    return 1 if counts["MISMATCH"] or danger else 0


if __name__ == "__main__":
    raise SystemExit(main())
