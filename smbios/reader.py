"""Raw SMBIOS table acquisition.

Fetches the raw SMBIOS table from the running Windows system via the
GetSystemFirmwareTable API (no admin rights required), or loads a
previously-saved raw dump from disk.
"""
from __future__ import annotations

import ctypes
import struct
from dataclasses import dataclass


class SmbiosReadError(RuntimeError):
    pass


@dataclass
class RawSmbios:
    major_version: int
    minor_version: int
    dmi_revision: int
    table_data: bytes
    raw_full: bytes  # RawSMBIOSData header + table_data, as returned by the API


# Provider signature 'RSMB': GetSystemFirmwareTable expects the four
# ASCII characters packed most-significant-byte-first (the C multi-char
# constant 'RSMB' convention MSDN's samples use), i.e. big-endian.
_PROVIDER_RSMB = int.from_bytes(b"RSMB", "big")


def read_from_system() -> RawSmbios:
    kernel32 = ctypes.windll.kernel32
    GetSystemFirmwareTable = kernel32.GetSystemFirmwareTable
    GetSystemFirmwareTable.argtypes = [
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_void_p,
        ctypes.c_uint32,
    ]
    GetSystemFirmwareTable.restype = ctypes.c_uint32

    size = GetSystemFirmwareTable(_PROVIDER_RSMB, 0, None, 0)
    if size == 0:
        raise SmbiosReadError(
            "GetSystemFirmwareTable returned 0 bytes; the RSMB provider is "
            "unavailable on this system."
        )

    buf = ctypes.create_string_buffer(size)
    written = GetSystemFirmwareTable(_PROVIDER_RSMB, 0, buf, size)
    if written == 0 or written > size:
        raise SmbiosReadError(
            f"GetSystemFirmwareTable failed on the data call (requested "
            f"{size} bytes, got {written})."
        )

    raw = buf.raw[:written]
    return _parse_raw_header(raw)


def read_from_file(path: str) -> RawSmbios:
    with open(path, "rb") as f:
        raw = f.read()
    return _parse_raw_header(raw)


def _parse_raw_header(raw: bytes) -> RawSmbios:
    if len(raw) < 8:
        raise SmbiosReadError(
            f"Buffer too short to contain a RawSMBIOSData header ({len(raw)} bytes)."
        )

    used_20, major, minor, dmi_rev, length = struct.unpack_from("<BBBBI", raw, 0)

    if major not in (2, 3):
        raise SmbiosReadError(
            f"Unexpected SMBIOS major version byte ({major}); the RawSMBIOSData "
            f"header appears malformed."
        )

    table_data = raw[8:]
    if length != len(table_data):
        raise SmbiosReadError(
            f"RawSMBIOSData.Length ({length}) does not match the actual table "
            f"data size ({len(table_data)} bytes); refusing to parse a "
            f"possibly-corrupt buffer."
        )

    return RawSmbios(
        major_version=major,
        minor_version=minor,
        dmi_revision=dmi_rev,
        table_data=table_data,
        raw_full=raw,
    )
