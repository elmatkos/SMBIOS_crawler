# SMBIOS Crawler

A Python tool that walks the entire SMBIOS table on a live Windows system and generates a
self-contained HTML report of everything it finds.

Reads the raw SMBIOS table via the `GetSystemFirmwareTable` Windows API (no admin rights
required), walks every structure without dropping any — including OEM-specific types (128-255) —
decodes the most commonly needed types into human-readable fields, and falls back to a raw hex +
string dump for anything not yet decoded.

## Usage

```
python smbios_crawler.py
```

Writes `report.html` in the current directory. Options:

```
python smbios_crawler.py --output out.html      # choose the report path
python smbios_crawler.py --dump raw.bin          # also save the raw SMBIOS table bytes
python smbios_crawler.py --input raw.bin         # parse a previously saved dump instead of live HW
python smbios_crawler.py --open                  # open the report in the default browser
```

No external dependencies — Python standard library only (`ctypes`, `struct`, `argparse`, `html`).

## Report

A single self-contained HTML file (no external assets, dark/light theme aware) with:

- A summary header (SMBIOS version, structure count, system identity, BIOS version)
- A sidebar index grouped by structure type; the header stays fixed while the index and the
  structure list scroll independently
- One card per structure instance with a decoded field table and a collapsible raw hex/string dump
- A client-side text filter over every field, type, and handle

The report contains the machine's real serial numbers, UUID, and asset tags as reported by SMBIOS
— treat it like you would any other hardware inventory export before sharing it.

## Decoded structure types

BIOS Information, System Information, Baseboard, System Enclosure/Chassis, Processor Information,
Cache Information, Port Connector, System Slots, OEM Strings, BIOS Language, Physical Memory
Array, Memory Device, Memory Array Mapped Address, Hardware Security, System Boot Information,
IPMI Device, System Power Supply, Additional Information, Onboard Devices Extended, TPM Device.

Every other structure type is still walked and shown (raw hex + string table), just not
field-decoded yet — see `project.md` for how to add a decoder for a new type.

## Validation

Cross-checked against `Get-CimInstance` (`Win32_BIOS`, `Win32_ComputerSystemProduct`,
`Win32_Processor`, `Win32_PhysicalMemory`) on real hardware: UUID, BIOS version/date, processor
core/thread counts and speed, and per-DIMM size/speed/part number all matched exactly.
