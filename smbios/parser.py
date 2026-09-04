"""Type-specific field decoders on top of the structure walker.

Every decoder returns a plain list of (label, value) string pairs and must
never raise or crash the report: fields beyond the structure's actual
`length` (older SMBIOS revisions had shorter structures) are reported as
"not present in this SMBIOS version" instead of being read out of bounds or
out of the string area.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field as dc_field

from . import enums
from .walker import RawStructure

NOT_PRESENT = "(not present in this SMBIOS version)"


@dataclass
class DecodedStructure:
    raw: RawStructure
    type_name: str
    fields: list = dc_field(default_factory=list)  # list[(label, value)]


def _has(data: bytes, offset: int, size: int) -> bool:
    return offset + size <= len(data)


def u8(data: bytes, offset: int):
    return data[offset] if _has(data, offset, 1) else None


def u16(data: bytes, offset: int):
    return struct.unpack_from("<H", data, offset)[0] if _has(data, offset, 2) else None


def u32(data: bytes, offset: int):
    return struct.unpack_from("<I", data, offset)[0] if _has(data, offset, 4) else None


def u64(data: bytes, offset: int):
    return struct.unpack_from("<Q", data, offset)[0] if _has(data, offset, 8) else None


def raw_bytes(data: bytes, offset: int, size: int):
    return data[offset:offset + size] if _has(data, offset, size) else None


def fmt(value, formatter=str) -> str:
    if value is None:
        return NOT_PRESENT
    return formatter(value)


def hexs(value: bytes) -> str:
    return value.hex(" ").upper() if value is not None else NOT_PRESENT


TYPE_NAMES = {
    0: "BIOS Information", 1: "System Information",
    2: "Baseboard (or Module) Information", 3: "System Enclosure or Chassis",
    4: "Processor Information", 5: "Memory Controller Information (obsolete)",
    6: "Memory Module Information (obsolete)", 7: "Cache Information",
    8: "Port Connector Information", 9: "System Slots",
    10: "On Board Devices Information (obsolete)", 11: "OEM Strings",
    12: "System Configuration Options", 13: "BIOS Language Information",
    14: "Group Associations", 15: "System Event Log",
    16: "Physical Memory Array", 17: "Memory Device",
    18: "32-bit Memory Error Information", 19: "Memory Array Mapped Address",
    20: "Memory Device Mapped Address", 21: "Built-in Pointing Device",
    22: "Portable Battery", 23: "System Reset", 24: "Hardware Security",
    25: "System Power Controls", 26: "Voltage Probe", 27: "Cooling Device",
    28: "Temperature Probe", 29: "Electrical Current Probe",
    30: "Out-of-Band Remote Access", 31: "Boot Integrity Services",
    32: "System Boot Information", 33: "64-bit Memory Error Information",
    34: "Management Device", 35: "Management Device Component",
    36: "Management Device Threshold Data", 37: "Memory Channel",
    38: "IPMI Device Information", 39: "System Power Supply",
    40: "Additional Information", 41: "Onboard Devices Extended Information",
    42: "Management Controller Host Interface",
    43: "TPM Device", 44: "Processor Additional Information",
    45: "Firmware Inventory Information", 46: "String Property",
    126: "Inactive", 127: "End-Of-Table",
}


def type_name(t: int) -> str:
    if t in TYPE_NAMES:
        return TYPE_NAMES[t]
    if 128 <= t <= 255:
        return f"OEM-specific (Type {t})"
    return f"Unknown (Type {t})"


def decode(s: RawStructure) -> DecodedStructure:
    decoder = _DECODERS.get(s.type, _decode_generic)
    try:
        fields = decoder(s)
    except Exception as exc:  # decoder bug must not drop the structure
        fields = [
            ("Decoder error", f"{exc!r} -- falling back to raw dump"),
        ] + _generic_fields(s)
    return DecodedStructure(raw=s, type_name=type_name(s.type), fields=fields)


def _generic_fields(s: RawStructure) -> list:
    out = [("Formatted area (hex)", hexs(s.formatted))]
    if s.strings:
        for i, string in enumerate(s.strings, start=1):
            out.append((f"String {i}", string))
    else:
        out.append(("Strings", "(none)"))
    return out


def _decode_generic(s: RawStructure) -> list:
    return _generic_fields(s)


# ---------------------------------------------------------------- Type 0 --

def _decode_bios_info(s: RawStructure) -> list:
    d = s.formatted
    out = [
        ("Vendor", s.get_string(u8(d, 0x04)) or NOT_PRESENT),
        ("BIOS Version", s.get_string(u8(d, 0x05)) or NOT_PRESENT),
        ("BIOS Starting Address Segment", fmt(u16(d, 0x06), lambda v: f"0x{v:04X}")),
        ("BIOS Release Date", s.get_string(u8(d, 0x08)) or NOT_PRESENT),
    ]
    rom_size = u8(d, 0x09)
    if rom_size is not None:
        size_str = "16 MB or more (see Extended ROM Size)" if rom_size == 0xFF else f"{64 * (rom_size + 1)} KB"
        out.append(("BIOS ROM Size", size_str))
    else:
        out.append(("BIOS ROM Size", NOT_PRESENT))

    chars = u64(d, 0x0A)
    if chars is not None:
        flags = enums.bios_characteristics(chars)
        out.append(("BIOS Characteristics", ", ".join(flags) if flags else "(none set)"))
    else:
        out.append(("BIOS Characteristics", NOT_PRESENT))

    ext1 = u8(d, 0x12)
    if ext1 is not None:
        flags = enums.bios_characteristics_ext1(ext1)
        out.append(("BIOS Characteristics Ext. Byte 1", ", ".join(flags) if flags else "(none set)"))
    ext2 = u8(d, 0x13)
    if ext2 is not None:
        flags = enums.bios_characteristics_ext2(ext2)
        out.append(("BIOS Characteristics Ext. Byte 2", ", ".join(flags) if flags else "(none set)"))

    maj = u8(d, 0x14)
    minr = u8(d, 0x15)
    if maj is not None and minr is not None:
        out.append(("System BIOS Version", f"{maj}.{minr}"))
    ec_maj = u8(d, 0x16)
    ec_min = u8(d, 0x17)
    if ec_maj is not None and ec_min is not None and not (ec_maj == 0xFF and ec_min == 0xFF):
        out.append(("Embedded Controller Firmware Version", f"{ec_maj}.{ec_min}"))

    ext_rom = u16(d, 0x18)
    if ext_rom is not None:
        unit = "GB" if (ext_rom >> 14) == 1 else "MB"
        size = ext_rom & 0x3FFF
        out.append(("Extended BIOS ROM Size", f"{size} {unit}"))

    return out


# ---------------------------------------------------------------- Type 1 --

def _decode_uuid(raw16: bytes) -> str:
    if raw16 is None or len(raw16) != 16:
        return NOT_PRESENT
    if all(b == 0xFF for b in raw16):
        return "Not present (all 0xFF)"
    if all(b == 0x00 for b in raw16):
        return "Not set (all 0x00)"
    time_low, time_mid, time_hi = struct.unpack_from("<IHH", raw16, 0)
    clock_and_node = raw16[8:16].hex().upper()
    return f"{time_low:08X}-{time_mid:04X}-{time_hi:04X}-{clock_and_node[0:4]}-{clock_and_node[4:16]}"


def _decode_system_info(s: RawStructure) -> list:
    d = s.formatted
    out = [
        ("Manufacturer", s.get_string(u8(d, 0x04)) or NOT_PRESENT),
        ("Product Name", s.get_string(u8(d, 0x05)) or NOT_PRESENT),
        ("Version", s.get_string(u8(d, 0x06)) or NOT_PRESENT),
        ("Serial Number", s.get_string(u8(d, 0x07)) or NOT_PRESENT),
        ("UUID", _decode_uuid(raw_bytes(d, 0x08, 16))),
    ]
    wake = u8(d, 0x18)
    if wake is not None:
        out.append(("Wake-up Type", enums.wakeup_type(wake)))
    sku = u8(d, 0x19)
    if sku is not None:
        out.append(("SKU Number", s.get_string(sku) or NOT_PRESENT))
    fam = u8(d, 0x1A)
    if fam is not None:
        out.append(("Family", s.get_string(fam) or NOT_PRESENT))
    return out


# ---------------------------------------------------------------- Type 2 --

def _decode_baseboard(s: RawStructure) -> list:
    d = s.formatted
    out = [
        ("Manufacturer", s.get_string(u8(d, 0x04)) or NOT_PRESENT),
        ("Product", s.get_string(u8(d, 0x05)) or NOT_PRESENT),
        ("Version", s.get_string(u8(d, 0x06)) or NOT_PRESENT),
        ("Serial Number", s.get_string(u8(d, 0x07)) or NOT_PRESENT),
        ("Asset Tag", s.get_string(u8(d, 0x08)) or NOT_PRESENT),
    ]
    feat = u8(d, 0x09)
    if feat is not None:
        flags = []
        if feat & 0x01:
            flags.append("Hosting board")
        if feat & 0x02:
            flags.append("Requires at least one daughter board")
        if feat & 0x04:
            flags.append("Removable")
        if feat & 0x08:
            flags.append("Replaceable")
        if feat & 0x10:
            flags.append("Hot swappable")
        out.append(("Feature Flags", ", ".join(flags) if flags else "(none)"))
    loc = u8(d, 0x0A)
    if loc is not None:
        out.append(("Location in Chassis", s.get_string(loc) or NOT_PRESENT))
    chassis_handle = u16(d, 0x0C)
    if chassis_handle is not None:
        out.append(("Chassis Handle", f"0x{chassis_handle:04X}"))
    btype = u8(d, 0x0E)
    if btype is not None:
        out.append(("Board Type", enums.board_type(btype)))
    n_obj = u8(d, 0x0F)
    if n_obj:
        handles = []
        for i in range(n_obj):
            h = u16(d, 0x10 + i * 2)
            if h is not None:
                handles.append(f"0x{h:04X}")
        out.append(("Contained Object Handles", ", ".join(handles) if handles else NOT_PRESENT))
    return out


# ---------------------------------------------------------------- Type 3 --

def _decode_chassis(s: RawStructure) -> list:
    d = s.formatted
    out = [("Manufacturer", s.get_string(u8(d, 0x04)) or NOT_PRESENT)]
    ctype = u8(d, 0x05)
    if ctype is not None:
        lock = " (chassis lock present)" if ctype & 0x80 else ""
        out.append(("Type", enums.chassis_type(ctype) + lock))
    out.append(("Version", s.get_string(u8(d, 0x06)) or NOT_PRESENT))
    out.append(("Serial Number", s.get_string(u8(d, 0x07)) or NOT_PRESENT))
    out.append(("Asset Tag Number", s.get_string(u8(d, 0x08)) or NOT_PRESENT))
    boot_state = u8(d, 0x09)
    if boot_state is not None:
        out.append(("Boot-up State", enums.state_type(boot_state)))
    psu_state = u8(d, 0x0A)
    if psu_state is not None:
        out.append(("Power Supply State", enums.state_type(psu_state)))
    thermal_state = u8(d, 0x0B)
    if thermal_state is not None:
        out.append(("Thermal State", enums.state_type(thermal_state)))
    sec = u8(d, 0x0C)
    if sec is not None:
        out.append(("Security Status", enums.security_status(sec)))
    height = u8(d, 0x11)
    if height is not None:
        out.append(("Height (U)", str(height) if height else "Unspecified"))
    cords = u8(d, 0x12)
    if cords is not None:
        out.append(("Number of Power Cords", str(cords) if cords else "Unspecified"))
    sku_off = None
    n_elem = u8(d, 0x13)
    rec_len = u8(d, 0x14)
    if n_elem is not None and rec_len is not None:
        sku_off = 0x15 + n_elem * rec_len
        out.append(("Contained Elements", f"{n_elem} element(s), {rec_len} byte(s) each"))
    if sku_off is not None:
        sku_idx = u8(d, sku_off)
        if sku_idx is not None:
            out.append(("SKU Number", s.get_string(sku_idx) or NOT_PRESENT))
    return out


# ---------------------------------------------------------------- Type 4 --

def _decode_processor(s: RawStructure) -> list:
    d = s.formatted
    out = [("Socket Designation", s.get_string(u8(d, 0x04)) or NOT_PRESENT)]
    ptype = u8(d, 0x05)
    if ptype is not None:
        out.append(("Processor Type", enums.processor_type(ptype)))
    pfam = u8(d, 0x06)
    fam2 = u16(d, 0x28)
    if pfam is not None:
        if pfam == 0xFE and fam2 is not None:
            out.append(("Processor Family", enums.processor_family(fam2)))
        else:
            out.append(("Processor Family", enums.processor_family(pfam)))
    out.append(("Processor Manufacturer", s.get_string(u8(d, 0x07)) or NOT_PRESENT))
    cpuid = raw_bytes(d, 0x08, 8)
    out.append(("Processor ID", hexs(cpuid)))
    out.append(("Processor Version", s.get_string(u8(d, 0x10)) or NOT_PRESENT))
    voltage = u8(d, 0x11)
    if voltage is not None:
        if voltage & 0x80:
            out.append(("Voltage", f"{(voltage & 0x7F) / 10:.1f} V"))
        else:
            legacy = [f"{v}V" for bit, v in ((0, 5.0), (1, 3.3), (2, 2.9)) if voltage & (1 << bit)]
            out.append(("Voltage", "/".join(legacy) if legacy else NOT_PRESENT))
    ext_clock = u16(d, 0x12)
    if ext_clock is not None:
        out.append(("External Clock", f"{ext_clock} MHz" if ext_clock else "Unknown"))
    max_speed = u16(d, 0x14)
    if max_speed is not None:
        out.append(("Max Speed", f"{max_speed} MHz" if max_speed else "Unknown"))
    cur_speed = u16(d, 0x16)
    if cur_speed is not None:
        out.append(("Current Speed", f"{cur_speed} MHz" if cur_speed else "Unknown"))
    status = u8(d, 0x18)
    if status is not None:
        populated = "Populated" if status & 0x40 else "Unpopulated"
        cpu_status = {0: "Unknown", 1: "CPU Enabled", 2: "CPU Disabled by User",
                      3: "CPU Disabled by BIOS", 4: "CPU is Idle"}.get(status & 0x07, "Reserved")
        out.append(("Status", f"{populated}, {cpu_status}"))
    upgrade = u8(d, 0x19)
    if upgrade is not None:
        out.append(("Processor Upgrade", enums.processor_upgrade(upgrade)))
    for label, off in (("L1 Cache Handle", 0x1A), ("L2 Cache Handle", 0x1C), ("L3 Cache Handle", 0x1E)):
        h = u16(d, off)
        if h is not None:
            out.append((label, "Not provided" if h == 0xFFFF else f"0x{h:04X}"))
    serial = u8(d, 0x20)
    if serial is not None:
        out.append(("Serial Number", s.get_string(serial) or NOT_PRESENT))
    asset = u8(d, 0x21)
    if asset is not None:
        out.append(("Asset Tag", s.get_string(asset) or NOT_PRESENT))
    part = u8(d, 0x22)
    if part is not None:
        out.append(("Part Number", s.get_string(part) or NOT_PRESENT))

    core_count = u8(d, 0x23)
    core_enabled = u8(d, 0x24)
    thread_count = u8(d, 0x25)
    core_count2 = u16(d, 0x2A)
    core_enabled2 = u16(d, 0x2C)
    thread_count2 = u16(d, 0x2E)
    if core_count is not None:
        val = core_count2 if core_count == 0xFF and core_count2 is not None else core_count
        out.append(("Core Count", str(val) if val else "Unknown"))
    if core_enabled is not None:
        val = core_enabled2 if core_enabled == 0xFF and core_enabled2 is not None else core_enabled
        out.append(("Core Enabled", str(val) if val else "Unknown"))
    if thread_count is not None:
        val = thread_count2 if thread_count == 0xFF and thread_count2 is not None else thread_count
        out.append(("Thread Count", str(val) if val else "Unknown"))

    char = u16(d, 0x26)
    if char is not None:
        bits = {2: "64-bit Capable", 3: "Multi-Core", 4: "Hardware Thread",
                5: "Execute Protection", 6: "Enhanced Virtualization",
                7: "Power/Performance Control", 8: "128-bit Capable",
                9: "Arm64 SoC ID"}
        flags = [d_ for bit, d_ in bits.items() if char & (1 << bit)]
        out.append(("Processor Characteristics", ", ".join(flags) if flags else "(none)"))

    return out


# ---------------------------------------------------------------- Type 7 --

def _decode_cache(s: RawStructure) -> list:
    d = s.formatted
    out = [("Socket Designation", s.get_string(u8(d, 0x04)) or NOT_PRESENT)]
    cfg = u16(d, 0x05)
    if cfg is not None:
        level = (cfg & 0x07) + 1
        socketed = "Socketed" if cfg & 0x08 else "Not Socketed"
        enabled = "Enabled" if cfg & 0x80 else "Disabled"
        location = {0: "Internal", 1: "External", 2: "Reserved", 3: "Unknown"}[(cfg >> 5) & 0x03]
        mode = {0: "Write Through", 1: "Write Back", 2: "Varies with Memory Address",
                3: "Unknown"}[(cfg >> 8) & 0x03]
        out.append(("Cache Configuration", f"L{level}, {location}, {socketed}, {enabled}, {mode}"))

    def size_field(word):
        if word is None:
            return None
        granularity = "MB" if word & 0x8000 else "KB"
        return (word & 0x7FFF), granularity

    max_size = size_field(u16(d, 0x07))
    if max_size:
        out.append(("Maximum Cache Size", f"{max_size[0]} {max_size[1]}"))
    inst_size = size_field(u16(d, 0x09))
    if inst_size:
        out.append(("Installed Size", f"{inst_size[0]} {inst_size[1]}" if inst_size[0] else "Not Installed"))

    supported_sram = u16(d, 0x0B)
    if supported_sram is not None:
        out.append(("Supported SRAM Type", enums.cache_sram_types(supported_sram)))
    current_sram = u16(d, 0x0D)
    if current_sram is not None:
        out.append(("Current SRAM Type", enums.cache_sram_types(current_sram)))
    speed = u8(d, 0x0F)
    if speed is not None:
        out.append(("Cache Speed", f"{speed} ns" if speed else "Unknown"))
    ecc = u8(d, 0x10)
    if ecc is not None:
        out.append(("Error Correction Type", enums.cache_error_correction(ecc)))
    stype = u8(d, 0x11)
    if stype is not None:
        out.append(("System Cache Type", enums.cache_system_type(stype)))
    assoc = u8(d, 0x12)
    if assoc is not None:
        out.append(("Associativity", enums.cache_associativity(assoc)))

    max_size2 = u32(d, 0x13)
    if max_size2 is not None:
        granularity = "MB" if max_size2 & 0x80000000 else "KB"
        out.append(("Maximum Cache Size 2", f"{max_size2 & 0x7FFFFFFF} {granularity}"))
    inst_size2 = u32(d, 0x17)
    if inst_size2 is not None:
        granularity = "MB" if inst_size2 & 0x80000000 else "KB"
        out.append(("Installed Cache Size 2", f"{inst_size2 & 0x7FFFFFFF} {granularity}"))

    return out


# ---------------------------------------------------------------- Type 8 --

def _decode_port_connector(s: RawStructure) -> list:
    d = s.formatted
    out = [
        ("Internal Reference Designator", s.get_string(u8(d, 0x04)) or NOT_PRESENT),
    ]
    itype = u8(d, 0x05)
    if itype is not None:
        out.append(("Internal Connector Type", enums.port_connector_type(itype)))
    out.append(("External Reference Designator", s.get_string(u8(d, 0x06)) or NOT_PRESENT))
    etype = u8(d, 0x07)
    if etype is not None:
        out.append(("External Connector Type", enums.port_connector_type(etype)))
    ptype = u8(d, 0x08)
    if ptype is not None:
        out.append(("Port Type", enums.port_type(ptype)))
    return out


# ---------------------------------------------------------------- Type 9 --

def _decode_system_slot(s: RawStructure) -> list:
    d = s.formatted
    out = [("Slot Designation", s.get_string(u8(d, 0x04)) or NOT_PRESENT)]
    stype = u8(d, 0x05)
    if stype is not None:
        out.append(("Slot Type", enums.slot_type(stype)))
    width = u8(d, 0x06)
    if width is not None:
        out.append(("Slot Data Bus Width", enums.slot_data_bus_width(width)))
    usage = u8(d, 0x07)
    if usage is not None:
        out.append(("Current Usage", enums.slot_usage(usage)))
    length = u8(d, 0x08)
    if length is not None:
        length_map = {0x01: "Other", 0x02: "Unknown", 0x03: "Short Length", 0x04: "Long Length"}
        out.append(("Slot Length", length_map.get(length, f"Reserved (0x{length:02X})")))
    slot_id = u16(d, 0x09)
    if slot_id is not None:
        out.append(("Slot ID", f"0x{slot_id:04X}"))
    char1 = u8(d, 0x0B)
    if char1 is not None:
        bits = {1: "5.0 volts", 2: "3.3 volts", 3: "Shared slot",
                4: "PC Card-16 supported", 5: "CardBus supported",
                6: "Zoom Video supported", 7: "Modem ring resume supported"}
        flags = [v for b, v in bits.items() if char1 & (1 << b)]
        out.append(("Slot Characteristics 1", ", ".join(flags) if flags else "(none)"))
    char2 = u8(d, 0x0C)
    if char2 is not None:
        bits = {0: "PME signal supported", 1: "Hot-plug devices supported",
                2: "SMBus signal supported", 3: "PCIe bifurcation supported",
                4: "Async/surprise removal supported", 5: "Flexbus slot, CXL 1.0 capable",
                6: "Flexbus slot, CXL 2.0 capable", 7: "Flexbus slot, CXL 3.0 capable"}
        flags = [v for b, v in bits.items() if char2 & (1 << b)]
        out.append(("Slot Characteristics 2", ", ".join(flags) if flags else "(none)"))
    seg = u16(d, 0x0D)
    bus = u8(d, 0x0F)
    devfn = u8(d, 0x10)
    if seg is not None and bus is not None and devfn is not None:
        out.append(("PCI Address", f"{seg:04x}:{bus:02x}:{devfn >> 3:02x}.{devfn & 0x07}"))
    dbw2 = u8(d, 0x11)
    if dbw2 is not None:
        out.append(("Data Bus Width", enums.slot_data_bus_width(dbw2)))
    return out


# --------------------------------------------------------------- Type 11 --

def _decode_oem_strings(s: RawStructure) -> list:
    d = s.formatted
    count = u8(d, 0x04)
    out = [("Number of Strings", fmt(count))]
    for i, string in enumerate(s.strings, start=1):
        out.append((f"OEM String {i}", string))
    return out


# --------------------------------------------------------------- Type 13 --

def _decode_bios_language(s: RawStructure) -> list:
    d = s.formatted
    out = []
    n = u8(d, 0x04)
    if n is not None:
        out.append(("Installable Languages", str(n)))
    flags = u8(d, 0x05)
    if flags is not None:
        out.append(("Flags", "Abbreviated format" if flags & 0x01 else "Long format"))
    cur = u8(d, 0x15)
    if cur is not None:
        out.append(("Current Language", s.get_string(cur) or NOT_PRESENT))
    for i, string in enumerate(s.strings, start=1):
        out.append((f"Language {i}", string))
    return out


# --------------------------------------------------------------- Type 16 --

def _decode_physical_memory_array(s: RawStructure) -> list:
    d = s.formatted
    out = []
    loc = u8(d, 0x04)
    if loc is not None:
        out.append(("Location", enums.memory_array_location(loc)))
    use = u8(d, 0x05)
    if use is not None:
        out.append(("Use", enums.memory_array_use(use)))
    ecc = u8(d, 0x06)
    if ecc is not None:
        out.append(("Memory Error Correction", enums.memory_error_correction(ecc)))
    max_cap = u32(d, 0x07)
    ext_cap = u64(d, 0x0F)
    if max_cap is not None:
        if max_cap == 0x80000000 and ext_cap is not None:
            out.append(("Maximum Capacity", f"{ext_cap} bytes ({ext_cap // (1024**3)} GB)"))
        else:
            out.append(("Maximum Capacity", f"{max_cap} KB ({max_cap // (1024*1024)} GB)"))
    err_handle = u16(d, 0x0B)
    if err_handle is not None:
        out.append(("Memory Error Information Handle", "None" if err_handle == 0xFFFE else f"0x{err_handle:04X}"))
    n_devices = u16(d, 0x0D)
    if n_devices is not None:
        out.append(("Number of Memory Devices", str(n_devices)))
    return out


# --------------------------------------------------------------- Type 17 --

def _decode_memory_device(s: RawStructure) -> list:
    d = s.formatted
    out = []
    arr_handle = u16(d, 0x04)
    if arr_handle is not None:
        out.append(("Physical Memory Array Handle", f"0x{arr_handle:04X}"))
    err_handle = u16(d, 0x06)
    if err_handle is not None:
        out.append(("Memory Error Information Handle", "None" if err_handle == 0xFFFE else f"0x{err_handle:04X}"))
    total_width = u16(d, 0x08)
    if total_width is not None:
        out.append(("Total Width", f"{total_width} bits" if total_width != 0xFFFF else "Unknown"))
    data_width = u16(d, 0x0A)
    if data_width is not None:
        out.append(("Data Width", f"{data_width} bits" if data_width != 0xFFFF else "Unknown"))

    size = u16(d, 0x0C)
    ext_size = u32(d, 0x1C)
    size_str = NOT_PRESENT
    if size is not None:
        if size == 0:
            size_str = "No Module Installed"
        elif size == 0xFFFF:
            size_str = "Unknown"
        elif size == 0x7FFF and ext_size is not None:
            size_str = f"{ext_size} MB"
        else:
            unit = "KB" if size & 0x8000 else "MB"
            size_str = f"{size & 0x7FFF} {unit}"
    out.append(("Size", size_str))

    form = u8(d, 0x0E)
    if form is not None:
        out.append(("Form Factor", enums.memory_form_factor(form)))
    dev_set = u8(d, 0x0F)
    if dev_set is not None:
        out.append(("Device Set", "None" if dev_set == 0 else ("Unknown" if dev_set == 0xFF else str(dev_set))))
    out.append(("Device Locator", s.get_string(u8(d, 0x10)) or NOT_PRESENT))
    out.append(("Bank Locator", s.get_string(u8(d, 0x11)) or NOT_PRESENT))
    mtype = u8(d, 0x12)
    if mtype is not None:
        out.append(("Memory Type", enums.memory_device_type(mtype)))
    detail = u16(d, 0x13)
    if detail is not None:
        bits = {2: "Fast-paged", 3: "Static column", 4: "Pseudo-static",
                5: "RAMBUS", 6: "Synchronous", 7: "CMOS", 8: "EDO",
                9: "Window DRAM", 10: "Cache DRAM", 11: "Non-volatile",
                12: "Registered (Buffered)", 13: "Unbuffered (Unregistered)",
                14: "LRDIMM"}
        flags = [v for b, v in bits.items() if detail & (1 << b)]
        out.append(("Type Detail", ", ".join(flags) if flags else "(none)"))
    speed = u16(d, 0x15)
    if speed is not None:
        out.append(("Speed", f"{speed} MT/s" if speed else "Unknown"))
    out.append(("Manufacturer", s.get_string(u8(d, 0x17)) or NOT_PRESENT))
    out.append(("Serial Number", s.get_string(u8(d, 0x18)) or NOT_PRESENT))
    out.append(("Asset Tag", s.get_string(u8(d, 0x19)) or NOT_PRESENT))
    out.append(("Part Number", s.get_string(u8(d, 0x1A)) or NOT_PRESENT))

    attr = u8(d, 0x1B)
    if attr is not None:
        rank = attr & 0x0F
        out.append(("Rank", str(rank) if rank else "Unknown"))

    cfg_speed = u16(d, 0x20)
    if cfg_speed is not None:
        out.append(("Configured Memory Speed", f"{cfg_speed} MT/s" if cfg_speed else "Unknown"))

    for label, off in (("Minimum Voltage", 0x22), ("Maximum Voltage", 0x24), ("Configured Voltage", 0x26)):
        v = u16(d, off)
        if v is not None:
            out.append((label, f"{v / 1000:.3f} V" if v else "Unknown"))

    tech = u8(d, 0x28)
    if tech is not None:
        tech_map = {0x01: "Other", 0x02: "Unknown", 0x03: "DRAM", 0x04: "NVDIMM-N",
                    0x05: "NVDIMM-F", 0x06: "NVDIMM-P", 0x07: "Intel Optane persistent memory"}
        out.append(("Memory Technology", tech_map.get(tech, f"Reserved (0x{tech:02X})")))

    firmware = u8(d, 0x2B)
    if firmware is not None:
        out.append(("Firmware Version", s.get_string(firmware) or NOT_PRESENT))

    return out


# --------------------------------------------------------------- Type 19 --

def _decode_memory_array_mapped_address(s: RawStructure) -> list:
    d = s.formatted
    out = []
    start = u32(d, 0x04)
    end = u32(d, 0x08)
    ext_start = u64(d, 0x0F)
    ext_end = u64(d, 0x17)
    if start == 0xFFFFFFFF and ext_start is not None:
        out.append(("Starting Address", f"0x{ext_start:016X}"))
        out.append(("Ending Address", f"0x{ext_end:016X}" if ext_end is not None else NOT_PRESENT))
    else:
        if start is not None:
            out.append(("Starting Address", f"0x{start:08X} ({start * 1024} bytes)"))
        if end is not None:
            out.append(("Ending Address", f"0x{end:08X} ({(end + 1) * 1024} bytes)"))
    handle = u16(d, 0x0C)
    if handle is not None:
        out.append(("Memory Array Handle", f"0x{handle:04X}"))
    width = u8(d, 0x0E)
    if width is not None:
        out.append(("Partition Width", str(width)))
    return out


# --------------------------------------------------------------- Type 24 --

def _decode_hardware_security(s: RawStructure) -> list:
    d = s.formatted
    settings = u8(d, 0x04)
    if settings is None:
        return [("Hardware Security Settings", NOT_PRESENT)]
    return [
        ("Power-on Password Status", enums.hw_security_status(settings >> 6)),
        ("Keyboard Password Status", enums.hw_security_status(settings >> 4)),
        ("Administrator Password Status", enums.hw_security_status(settings >> 2)),
        ("Front Panel Reset Status", enums.hw_security_status(settings)),
    ]


# --------------------------------------------------------------- Type 32 --

BOOT_STATUS_CODES = {
    0: "No errors detected", 1: "No bootable media",
    2: "Normal OS failed to load", 3: "Firmware-detected hardware failure",
    4: "OS-detected hardware failure", 5: "User-requested boot",
    6: "System security violation", 7: "Previously requested image",
    8: "System watchdog timer expired",
}


def _decode_system_boot_info(s: RawStructure) -> list:
    d = s.formatted
    code = u8(d, 0x0A)
    if code is None:
        return [("Boot Status", NOT_PRESENT)]
    label = BOOT_STATUS_CODES.get(code, "Vendor/OEM-specific" if code >= 128 else f"Reserved (0x{code:02X})")
    return [("Boot Status", label)]


# --------------------------------------------------------------- Type 38 --

def _decode_ipmi(s: RawStructure) -> list:
    d = s.formatted
    out = []
    itype = u8(d, 0x04)
    if itype is not None:
        out.append(("Interface Type", enums.ipmi_interface_type(itype)))
    rev = u8(d, 0x05)
    if rev is not None:
        out.append(("IPMI Specification Revision", f"{rev >> 4}.{rev & 0x0F}"))
    addr = u8(d, 0x06)
    if addr is not None:
        out.append(("I2C Slave Address", f"0x{addr >> 1:02X}"))
    base = u64(d, 0x08)
    if base is not None:
        mode = "I/O" if base & 0x01 else "Memory-mapped"
        out.append(("Base Address", f"0x{base & ~1:016X} ({mode})"))
    return out


# --------------------------------------------------------------- Type 39 --

def _decode_power_supply(s: RawStructure) -> list:
    d = s.formatted
    out = []
    group = u8(d, 0x04)
    if group is not None:
        out.append(("Power Unit Group", str(group) if group else "Not in a group"))
    out.append(("Location", s.get_string(u8(d, 0x05)) or NOT_PRESENT))
    out.append(("Device Name", s.get_string(u8(d, 0x06)) or NOT_PRESENT))
    out.append(("Manufacturer", s.get_string(u8(d, 0x07)) or NOT_PRESENT))
    out.append(("Serial Number", s.get_string(u8(d, 0x08)) or NOT_PRESENT))
    out.append(("Asset Tag Number", s.get_string(u8(d, 0x09)) or NOT_PRESENT))
    out.append(("Model Part Number", s.get_string(u8(d, 0x0A)) or NOT_PRESENT))
    out.append(("Revision Level", s.get_string(u8(d, 0x0B)) or NOT_PRESENT))
    cap = u16(d, 0x0C)
    if cap is not None:
        out.append(("Max Power Capacity", f"{cap} W" if cap != 0x8000 else "Unknown"))
    char = u16(d, 0x0E)
    if char is not None:
        hot_replaceable = "Hot-replaceable" if char & 0x01 else "Not hot-replaceable"
        present = "Present" if char & 0x02 else "Not present"
        pfc = "PFC supported" if char & 0x04 else "No PFC"
        status = {0: "Other", 1: "Unknown", 2: "OK", 3: "Non-critical", 4: "Critical"}.get((char >> 3) & 0x07, "?")
        dmm_type = {0: "Other", 1: "Unknown", 2: "Linear", 3: "Switching"}.get((char >> 6) & 0x0F, "?")
        out.append(("Power Supply Characteristics", f"{present}, {hot_replaceable}, {pfc}, Status: {status}, Type: {dmm_type}"))
    return out


# --------------------------------------------------------------- Type 40 --

def _decode_additional_information(s: RawStructure) -> list:
    d = s.formatted
    out = []
    n = u8(d, 0x04)
    out.append(("Number of Entries", fmt(n)))
    if n is None:
        return out
    pos = 0x05
    for i in range(1, n + 1):
        entry_len = u8(d, pos)
        if entry_len is None or entry_len < 6 or not _has(d, pos, entry_len):
            out.append((f"Entry {i}", "(truncated / malformed)"))
            break
        ref_handle = u16(d, pos + 1)
        ref_offset = u8(d, pos + 3)
        str_idx = u8(d, pos + 4)
        value = d[pos + 5:pos + entry_len]
        string_val = s.get_string(str_idx)
        out.append((
            f"Entry {i}",
            f"Referenced Handle 0x{ref_handle:04X}, Offset 0x{ref_offset:02X}, "
            f"Value {value.hex(' ').upper()}"
            + (f", String: \"{string_val}\"" if string_val else ""),
        ))
        pos += entry_len
    return out


# --------------------------------------------------------------- Type 41 --

def _decode_onboard_device_ext(s: RawStructure) -> list:
    d = s.formatted
    out = [("Reference Designation", s.get_string(u8(d, 0x04)) or NOT_PRESENT)]
    dtype = u8(d, 0x05)
    if dtype is not None:
        enabled = "Enabled" if dtype & 0x80 else "Disabled"
        out.append(("Device Type", f"{enums.onboard_device_type(dtype)} ({enabled})"))
    inst = u8(d, 0x06)
    if inst is not None:
        out.append(("Device Type Instance", str(inst)))
    seg = u16(d, 0x07)
    bus = u8(d, 0x09)
    devfn = u8(d, 0x0A)
    if seg is not None and bus is not None and devfn is not None:
        out.append(("PCI Address", f"{seg:04x}:{bus:02x}:{devfn >> 3:02x}.{devfn & 0x07}"))
    return out


# --------------------------------------------------------------- Type 43 --

def _decode_tpm(s: RawStructure) -> list:
    d = s.formatted
    out = []
    vendor_raw = raw_bytes(d, 0x04, 4)
    if vendor_raw is not None:
        ascii_id = vendor_raw.decode("ascii", errors="replace")
        out.append(("Vendor ID", f"{enums.tpm_vendor(ascii_id)} (\"{ascii_id}\")"))
    maj = u8(d, 0x08)
    minr = u8(d, 0x09)
    if maj is not None and minr is not None:
        out.append(("Spec Version", f"{maj}.{minr}"))
    fw1 = u32(d, 0x0A)
    fw2 = u32(d, 0x0E)
    if maj == 1 and fw1 is not None:
        out.append(("Firmware Version", f"{(fw1 >> 16) & 0xFFFF}.{fw1 & 0xFFFF}"))
    elif fw1 is not None:
        out.append(("Firmware Version 1", f"0x{fw1:08X}"))
        if fw2 is not None:
            out.append(("Firmware Version 2", f"0x{fw2:08X}"))
    desc_idx = u8(d, 0x12)
    if desc_idx is not None:
        out.append(("Description", s.get_string(desc_idx) or NOT_PRESENT))
    char = u64(d, 0x13)
    if char is not None:
        bits = {2: "TPM Device characteristics not supported",
                3: "Family configurable via firmware update",
                4: "Family configurable via platform software support",
                5: "Family configurable via OEM proprietary mechanism"}
        flags = [v for b, v in bits.items() if char & (1 << b)]
        out.append(("Characteristics", ", ".join(flags) if flags else "(none)"))
    return out


_DECODERS = {
    0: _decode_bios_info,
    1: _decode_system_info,
    2: _decode_baseboard,
    3: _decode_chassis,
    4: _decode_processor,
    7: _decode_cache,
    8: _decode_port_connector,
    9: _decode_system_slot,
    11: _decode_oem_strings,
    13: _decode_bios_language,
    16: _decode_physical_memory_array,
    17: _decode_memory_device,
    19: _decode_memory_array_mapped_address,
    24: _decode_hardware_security,
    32: _decode_system_boot_info,
    38: _decode_ipmi,
    39: _decode_power_supply,
    40: _decode_additional_information,
    41: _decode_onboard_device_ext,
    43: _decode_tpm,
}
