# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

A Python tool that reads the raw SMBIOS table from the live Windows system (no admin rights
required), walks every structure without dropping any, decodes the common types into
human-readable fields, and writes a single self-contained HTML report.

## Commands

```
# Run against the live system, writes report.html
C:\Users\elmatkos\AppData\Local\Programs\Python\Python312\python.exe smbios_crawler.py

# Choose output path, save a raw dump for later replay, open in browser
python smbios_crawler.py --output out.html --dump raw.bin --open

# Re-parse a previously saved dump instead of reading live hardware
python smbios_crawler.py --input raw.bin
```

No build step, no external dependencies (stdlib only: `ctypes`, `struct`, `html`, `argparse`).
There is no test suite; validation is done by cross-checking decoded values against
`Get-CimInstance Win32_BIOS` / `Win32_ComputerSystemProduct` / `Win32_Processor` /
`Win32_PhysicalMemory` in PowerShell.

Windows-only: `smbios/reader.py`'s live-system path depends on `ctypes.windll` /
`GetSystemFirmwareTable`. `--input` (parsing a saved dump) has no such dependency.

## Architecture

Four-layer pipeline, each layer with a single responsibility — this separation matters because the
walker and parser layers have different failure-tolerance requirements:

1. **`smbios/reader.py`** — acquires the raw `RawSMBIOSData` blob, either live
   (`read_from_system()`, via `GetSystemFirmwareTable`) or from a saved dump (`read_from_file()`).
   Both funnel through `_parse_raw_header()`, which strips the 8-byte header
   (`Used20CallingMethod`, `SMBIOSMajorVersion`, `SMBIOSMinorVersion`, `DmiRevision`, `Length`) and
   validates `Length` against the actual buffer size before anything downstream touches it.

   **Gotcha:** `GetSystemFirmwareTable`'s provider signature (`'RSMB'`) must be packed
   **big-endian** (`int.from_bytes(b"RSMB", "big")`), matching the MSVC multi-character-constant
   convention Microsoft's C samples rely on — packing it little-endian compiles and calls fine but
   returns `ERROR_INVALID_FUNCTION` / 0 bytes. The same applies to any other 4-char provider tag
   used with this API.

2. **`smbios/walker.py`** — splits the table into `RawStructure` records (type, handle, length,
   formatted bytes, string table) using only the generic SMBIOS structure framing (header +
   length-prefixed formatted area + double-NUL-terminated string set). This layer must never raise
   or skip a structure, including unrecognized OEM types (128-255) — it is what guarantees the
   crawl covers the *entire* table even when a higher-level decoder is wrong or missing for some
   type.

3. **`smbios/parser.py`** — per-type field decoders (`_decode_bios_info`, `_decode_processor`,
   etc., registered in `_DECODERS` by type number) that turn a `RawStructure` into an ordered list
   of `(label, value)` pairs. Every field read goes through bounds-checked helpers (`u8`/`u16`/
   `u32`/`u64`) that return `None` past the structure's actual `length` rather than reading into
   the string area — this is required because structures grew across SMBIOS revisions (e.g. Type 0
   has appeared as 0x12/0x13/0x14/0x18 bytes). A `try/except` around each decoder call in
   `decode()` guarantees a decoder bug degrades to a raw hex dump instead of losing the structure.
   Types without a registered decoder fall back to `_decode_generic` (raw hex + string list) —
   structurally complete, just not field-decoded. String indices are 1-based (0 = no string); use
   `RawStructure.get_string(idx)`, never index `.strings` directly.

4. **`smbios/enums.py`** — DMTF SMBIOS spec lookup tables (chassis type, processor family, memory
   type/form factor, port/slot type, etc.). Every lookup falls back to `"Unknown/Reserved (0xNN)"`
   instead of raising — an unrecognized code is expected on newer or unusual hardware (e.g. AMD
   Threadripper PRO's processor family byte 0x6B isn't in `PROCESSOR_FAMILIES` yet) and must not
   break the report.

**`smbios/report.py`** consumes the list of `DecodedStructure` plus the `RawSmbios` header info and
renders one self-contained HTML file (inline CSS/JS, dark/light via `prefers-color-scheme`, no
external assets) — grouped by type in a sidebar index, one card per structure instance with a
decoded field table plus a collapsible raw hex/string dump, and a client-side substring filter over
`data-search` attributes.

**`smbios_crawler.py`** is the thin CLI wiring the four layers together; it has no logic of its
own beyond argument parsing and file I/O.

## Adding a new decoded type

Add a `_decode_<name>(s: RawStructure) -> list` function in `parser.py` following the existing
pattern (bounds-checked reads, `s.get_string()` for string-index fields, enum lookups from
`enums.py` for coded bytes/words), then register it in the `_DECODERS` dict by SMBIOS type number.
Never assume a field exists — always check the bounds-checked helper didn't return `None` before
formatting it, and always cross-check new field offsets against DMTF SMBIOS spec 3.6.0 (offsets in
this codebase are 0-based from the start of the structure, i.e. offset 0x00 = Type byte).
