# file-magic-bytes-checker

[![CI](https://github.com/iamumarmushtaq/file-magic-bytes-checker/actions/workflows/ci.yml/badge.svg)](https://github.com/iamumarmushtaq/file-magic-bytes-checker/actions/workflows/ci.yml) [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/iamumarmushtaq/file-magic-bytes-checker/badge)](https://scorecard.dev/viewer/?uri=github.com/iamumarmushtaq/file-magic-bytes-checker) ![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white) ![Dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen) [![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

**Check that each file's magic bytes match its extension and catch executables in disguise.**

Point it at an upload folder, a download directory or a release bundle. It reads only the first 512 bytes of each file, works out what the file really is from its signature, and compares that with the extension. A PDF that is really a Windows executable, a JPEG that is really a Linux binary, or a `.png` that turns out to be an HTML error page all show up as `MISMATCH`, and the ones that could run code are marked `DANGER`.

## Run

No install and no third-party packages. Python 3.10 or newer:

```bash
python3 file_magic_bytes_checker.py examples/uploads
```

More ways to use it:

```bash
python3 file_magic_bytes_checker.py ~/Downloads                 # walk a folder
python3 file_magic_bytes_checker.py uploads/ --only-mismatches  # problems only
python3 file_magic_bytes_checker.py a.pdf b.jpg --json          # JSON report
python3 file_magic_bytes_checker.py repo/ --include-hidden      # include dot-files
```

Or install it as a command with `pip install git+https://github.com/iamumarmushtaq/file-magic-bytes-checker` and run `file-magic-bytes-checker`.

## Sample output

```console
$ python3 file_magic_bytes_checker.py examples/uploads
DANGER MISMATCH  examples/uploads/holiday-photo.jpg    ELF executable disguised as .jpg (expected JPEG image)
DANGER MISMATCH  examples/uploads/invoice-2026-11.pdf  Windows PE executable (MZ) disguised as .pdf (expected PDF document)
       MISMATCH  examples/uploads/avatar.png           expected PNG image, found text (often an HTML error page saved under the wrong name)
       MISMATCH  examples/uploads/backup.zip           expected ZIP container (zip, Office, jar, apk), found GZIP data
       UNKNOWN   examples/uploads/export.dat           no known signature
       OK        examples/uploads/budget.xlsx          ZIP container (zip, Office, jar, apk)
       OK        examples/uploads/deploy.sh            script with shebang
       OK        examples/uploads/logo.png             PNG image
       OK        examples/uploads/media/chime.mp3      MP3 audio
       OK        examples/uploads/media/intro.mp4      MP4/QuickTime video (ftyp)
       OK        examples/uploads/notes.txt            text
       OK        examples/uploads/q4-report.pdf        PDF document
       OK        examples/uploads/team-photo.jpg       JPEG image

13 files: 8 OK, 4 MISMATCH, 1 UNKNOWN, 2 dangerous
```

## What it recognises

- Images: PNG, JPEG, GIF, WEBP, BMP, ICO, TIFF
- Documents and data: PDF, RTF, OLE (old Office, MSI), SQLite
- Archives: ZIP (and docx, xlsx, pptx, jar, apk, epub, whl), GZIP, BZIP2, XZ, Zstandard, 7-Zip, RAR, TAR
- Media: MP4/MOV/HEIC (`ftyp`), MP3, OGG, FLAC, WAV, AVI
- Code that can run: Windows PE (MZ), ELF, Mach-O, Java class, WebAssembly, LNK shortcuts, shebang scripts
- `DANGER` when runnable content hides behind another extension, when an image or document holds PHP, JSP or `<script>` code, or when a name like `report.pdf.exe` uses a double extension

## Exit codes

| Code | Meaning |
| :--- | :--- |
| `0` | Every file matches its extension |
| `1` | At least one `MISMATCH` or `DANGER` file |
| `2` | A path does not exist or could not be read |

## Scope

Read-only: it opens each file, reads at most 512 bytes and closes it. Symlinks and dot-folders are skipped by default. The fixtures in `examples/uploads/` are a few header bytes each, not real programs.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

CI runs the tests on Python 3.10 to 3.13, and an OpenSSF Scorecard workflow checks the repo's supply-chain hygiene every week.

## How this was made

The initial scaffold was written with AI assistance. I reviewed the code, ran the tests and checked the sample output above by hand before publishing.

## License

[MIT](LICENSE) © 2026 Umar Mushtaq
