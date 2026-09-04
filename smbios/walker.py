"""Structure-level SMBIOS walker.

Splits the raw table data into individual structures without interpreting
any type-specific fields. This layer must never fail or drop a structure --
it is the guarantee that "the entire SMBIOS structure" gets crawled even if
a higher-level decoder for some type is wrong or missing.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field


@dataclass
class RawStructure:
    type: int
    handle: int
    length: int  # length of the formatted (non-string) area, header included
    formatted: bytes  # the formatted area, including the 4-byte header
    strings: list = field(default_factory=list)  # 1-based: strings[0] is string #1
    offset: int = 0  # byte offset of this structure within the table

    def get_string(self, index: int) -> str:
        """String-index lookup per SMBIOS convention (0 = no string)."""
        if index <= 0 or index > len(self.strings):
            return ""
        return self.strings[index - 1]


def _read_string_set(table_data: bytes, start: int) -> tuple[list[str], int]:
    """Read the NUL-separated string set starting at `start`.

    Returns (strings, offset_after_the_set). The set always ends with a
    double-NUL; an empty set is exactly "\\x00\\x00".
    """
    n = len(table_data)
    if start >= n:
        return [], start

    end = start
    while end + 1 < n and not (table_data[end] == 0 and table_data[end + 1] == 0):
        end += 1

    if end + 1 < n:
        section = table_data[start:end + 1]
        after = end + 2
    else:
        # Truncated table: no proper terminator found.
        section = table_data[start:n]
        after = n

    if section in (b"", b"\x00"):
        return [], after

    parts = section.split(b"\x00")
    if parts and parts[-1] == b"":
        parts = parts[:-1]
    strings = [p.decode("latin-1", errors="replace") for p in parts]
    return strings, after


def walk(table_data: bytes) -> list[RawStructure]:
    structures: list[RawStructure] = []
    pos = 0
    n = len(table_data)

    while pos + 4 <= n:
        struct_offset = pos
        s_type, s_length, s_handle = struct.unpack_from("<BBH", table_data, pos)

        if s_length < 4:
            # A zero/garbage length would loop forever; nothing more can be
            # trusted past this point.
            break

        formatted_end = pos + s_length
        if formatted_end > n:
            # Truncated table -- keep what we can see of the formatted area.
            structures.append(
                RawStructure(
                    type=s_type,
                    handle=s_handle,
                    length=s_length,
                    formatted=table_data[pos:n],
                    strings=[],
                    offset=struct_offset,
                )
            )
            break

        formatted = table_data[pos:formatted_end]
        strings, next_pos = _read_string_set(table_data, formatted_end)

        structures.append(
            RawStructure(
                type=s_type,
                handle=s_handle,
                length=s_length,
                formatted=formatted,
                strings=strings,
                offset=struct_offset,
            )
        )

        pos = next_pos

        if s_type == 127:  # End-Of-Table
            break

    return structures
