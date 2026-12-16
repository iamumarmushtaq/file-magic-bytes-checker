import contextlib
import io
import json
import os
import tempfile
import unittest

import file_magic_bytes_checker as fmb

EX = os.path.join(os.path.dirname(__file__), "..", "examples", "uploads")


def run(*args):
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        code = fmb.main(list(args))
    return code, out.getvalue()


class MagicTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def make(self, name, data):
        path = os.path.join(self.tmp.name, name)
        with open(path, "wb") as fh:
            fh.write(data)
        return fmb.check_file(path)

    def test_identify_signatures(self):
        cases = {
            b"\x89PNG\r\n\x1a\n": "PNG image", b"GIF89a": "GIF image", b"%PDF-1.4": "PDF document",
            b"PK\x03\x04": "ZIP container (zip, Office, jar, apk)", b"7z\xbc\xaf\x27\x1c": "7-Zip archive",
            b"RIFF\x00\x00\x00\x00WEBP": "WEBP image", b"\x00\x00\x00\x18ftypisom": "MP4/QuickTime video (ftyp)",
            b"SQLite format 3\x00": "SQLite database", b"\x00asm\x01\x00\x00\x00": "WebAssembly module",
            b"\xca\xfe\xba\xbe\x00\x00\x00\x34": "Java class file", b"\xca\xfe\xba\xbe\x00\x00\x00\x02": "Mach-O universal binary",
            b"OggS\x00": "OGG media", b"ID3\x04": "MP3 audio",
        }
        for head, name in cases.items():
            self.assertEqual(fmb.identify(head + b"\x00" * 16).name, name, head)
        self.assertEqual(fmb.identify(b"\x00" * 257 + b"ustar\x00").name, "TAR archive")
        self.assertIsNone(fmb.identify(b"hello"))

    def test_matching_files_are_ok(self):
        self.assertEqual(self.make("a.png", b"\x89PNG\r\n\x1a\n" + b"\x00" * 8)["status"], "OK")
        self.assertEqual(self.make("b.docx", b"PK\x03\x04" + b"\x00" * 8)["status"], "OK")
        self.assertEqual(self.make("run.py", b"#!/usr/bin/env python3\nprint(1)\n")["status"], "OK")
        self.assertEqual(self.make("README", b"plain words\n")["status"], "OK")

    def test_executable_disguised_as_document_is_dangerous(self):
        r = self.make("invoice.pdf", b"MZ" + b"\x00" * 30)
        self.assertEqual((r["status"], r["dangerous"]), ("MISMATCH", True))
        r = self.make("cat.gif", b"#!/bin/sh\necho hi\n")
        self.assertEqual((r["status"], r["dangerous"]), ("MISMATCH", True))

    def test_text_in_image_and_code_polyglot(self):
        r = self.make("pic.jpg", b"<html><body>Not Found</body></html>")
        self.assertEqual((r["status"], r["dangerous"]), ("MISMATCH", False))
        # Built at runtime: an image upload that carries server-side code.
        r = self.make("pic2.png", b"<" + b"?php echo 'sample'; ?>")
        self.assertEqual((r["status"], r["dangerous"]), ("MISMATCH", True))

    def test_double_extension_and_unknown(self):
        r = self.make("statement.pdf" + ".exe", b"MZ" + b"\x00" * 30)
        self.assertEqual(r["status"], "OK")
        self.assertTrue(r["dangerous"])
        self.assertEqual(self.make("blob.dat", bytes(range(1, 40)) + b"\x00")["status"], "UNKNOWN")
        self.assertEqual(self.make("empty.png", b"")["status"], "UNKNOWN")

    def test_walk_skips_hidden_and_symlinks(self):
        os.mkdir(os.path.join(self.tmp.name, ".git"))
        self.make(".git/obj", b"x")
        self.make("ok.txt", b"hi\n")
        os.symlink(os.path.join(self.tmp.name, "ok.txt"), os.path.join(self.tmp.name, "link.txt"))
        names = [os.path.basename(f) for f in fmb.walk([self.tmp.name], include_hidden=False)]
        self.assertEqual(names, ["ok.txt"])

    def test_example_folder_and_exit_codes(self):
        code, out = run(EX, "--json", "--only-mismatches")
        self.assertEqual(code, 1)
        data = json.loads(out)
        self.assertEqual(data["summary"]["dangerous"], 2)
        flagged = {os.path.basename(r["path"]) for r in data["results"] if r["dangerous"]}
        self.assertEqual(flagged, {"invoice-2026-11.pdf", "holiday-photo.jpg"})
        self.assertEqual(run(os.path.join(EX, "logo.png"), os.path.join(EX, "media"))[0], 0)
        self.assertEqual(run(os.path.join(EX, "missing.bin"))[0], 2)


if __name__ == "__main__":
    unittest.main()
