"""Lookup tables for enumerated SMBIOS field values (DMTF SMBIOS spec 3.6.0).

Every lookup function falls back to a "Reserved/Unknown (0xNN)" style string
for codes it doesn't recognize, rather than raising -- an unrecognized code
is expected on newer hardware and must never break the report.
"""
from __future__ import annotations


def _lookup(table: dict, code: int, label: str = "value") -> str:
    if code in table:
        return table[code]
    return f"Unknown/Reserved {label} (0x{code:02X})"


CHASSIS_TYPES = {
    0x01: "Other", 0x02: "Unknown", 0x03: "Desktop", 0x04: "Low Profile Desktop",
    0x05: "Pizza Box", 0x06: "Mini Tower", 0x07: "Tower", 0x08: "Portable",
    0x09: "Laptop", 0x0A: "Notebook", 0x0B: "Hand Held", 0x0C: "Docking Station",
    0x0D: "All in One", 0x0E: "Sub Notebook", 0x0F: "Space-saving",
    0x10: "Lunch Box", 0x11: "Main Server Chassis", 0x12: "Expansion Chassis",
    0x13: "SubChassis", 0x14: "Bus Expansion Chassis", 0x15: "Peripheral Chassis",
    0x16: "RAID Chassis", 0x17: "Rack Mount Chassis", 0x18: "Sealed-case PC",
    0x19: "Multi-system Chassis", 0x1A: "Compact PCI", 0x1B: "Advanced TCA",
    0x1C: "Blade", 0x1D: "Blade Enclosure", 0x1E: "Tablet", 0x1F: "Convertible",
    0x20: "Detachable", 0x21: "IoT Gateway", 0x22: "Embedded PC",
    0x23: "Mini PC", 0x24: "Stick PC",
}


def chassis_type(code: int) -> str:
    return _lookup(CHASSIS_TYPES, code & 0x7F, "chassis type")


WAKEUP_TYPES = {
    0x00: "Reserved", 0x01: "Other", 0x02: "Unknown", 0x03: "APM Timer",
    0x04: "Modem Ring", 0x05: "LAN Remote", 0x06: "Power Switch",
    0x07: "PCI PME#", 0x08: "AC Power Restored",
}


def wakeup_type(code: int) -> str:
    return _lookup(WAKEUP_TYPES, code, "wake-up type")


PROCESSOR_TYPES = {
    0x01: "Other", 0x02: "Unknown", 0x03: "Central Processor",
    0x04: "Math Processor", 0x05: "DSP Processor", 0x06: "Video Processor",
}


def processor_type(code: int) -> str:
    return _lookup(PROCESSOR_TYPES, code, "processor type")


# Non-exhaustive but covers the families actually seen in the field
# (x86/x64 desktop & laptop parts); DMTF's full table has 250+ entries.
PROCESSOR_FAMILIES = {
    0x01: "Other", 0x02: "Unknown", 0x03: "8086", 0x04: "80286",
    0x05: "Intel386", 0x06: "Intel486", 0x07: "8087", 0x08: "80287",
    0x09: "80387", 0x0A: "80487", 0x0B: "Pentium", 0x0C: "Pentium Pro",
    0x0D: "Pentium II", 0x0E: "Pentium MMX", 0x0F: "Celeron",
    0x10: "Pentium II Xeon", 0x11: "Pentium III", 0x12: "M1", 0x13: "M2",
    0x14: "Celeron M", 0x15: "Pentium 4 HT",
    0x18: "AMD Duron", 0x19: "K5", 0x1A: "K6", 0x1B: "K6-2", 0x1C: "K6-3",
    0x1D: "AMD Athlon", 0x1E: "AMD29000", 0x1F: "K6-2+",
    0x20: "Power PC", 0x21: "Power PC 601", 0x22: "Power PC 603",
    0x23: "Power PC 603+", 0x24: "Power PC 604",
    0x28: "Alpha", 0x29: "Alpha 21064", 0x2A: "Alpha 21066",
    0x2B: "Alpha 21164", 0x2C: "Alpha 21164PC", 0x2D: "Alpha 21164a",
    0x2E: "Alpha 21264", 0x2F: "Alpha 21364",
    0x30: "AMD Turion II Ultra Dual-Core Mobile M",
    0x31: "AMD Turion II Dual-Core Mobile M",
    0x32: "AMD Athlon II Dual-Core M", 0x33: "AMD Opteron 6100",
    0x34: "AMD Opteron 4100", 0x35: "AMD Opteron 6200",
    0x36: "AMD Opteron 4200", 0x37: "AMD FX",
    0x38: "MIPS", 0x39: "MIPS R4000", 0x3A: "MIPS R4200",
    0x3B: "MIPS R4400", 0x3C: "MIPS R4600", 0x3D: "MIPS R10000",
    0x3E: "AMD C-Series", 0x3F: "AMD E-Series",
    0x40: "AMD A-Series", 0x41: "AMD G-Series", 0x42: "AMD Z-Series",
    0x43: "AMD R-Series", 0x44: "AMD Opteron 4300",
    0x45: "AMD Opteron 6300", 0x46: "AMD Opteron 3300",
    0x47: "AMD FirePro", 0x48: "SPARC", 0x49: "SuperSPARC",
    0x50: "68040", 0x51: "68xxx", 0x52: "68000", 0x53: "68010",
    0x54: "68020", 0x55: "68030", 0x56: "AMD Athlon X4 Quad-Core",
    0x57: "AMD Opteron X1000", 0x58: "AMD Opteron X2000",
    0x59: "AMD Opteron A-Series", 0x5A: "AMD Opteron X3000",
    0x5B: "AMD Zen",
    0x60: "Hobbit", 0x70: "Crusoe TM5000", 0x71: "Crusoe TM3000",
    0x72: "Efficeon TM8000",
    0x78: "Weitek", 0x7A: "Itanium",
    0x7B: "AMD Athlon 64", 0x7C: "AMD Opteron", 0x7D: "AMD Sempron",
    0x7E: "AMD Turion 64 Mobile", 0x7F: "Dual-Core AMD Opteron",
    0x80: "AMD Athlon 64 X2 Dual-Core", 0x81: "AMD Turion 64 X2 Mobile",
    0x82: "Quad-Core AMD Opteron", 0x83: "Third-Generation AMD Opteron",
    0x84: "AMD Phenom FX Quad-Core", 0x85: "AMD Phenom X4 Quad-Core",
    0x86: "AMD Phenom X2 Dual-Core", 0x87: "AMD Athlon X2 Dual-Core",
    0x88: "PA-RISC", 0x89: "PA-RISC 8500", 0x8A: "PA-RISC 8000",
    0x8B: "PA-RISC 7300LC", 0x8C: "PA-RISC 7200", 0x8D: "PA-RISC 7100LC",
    0x8E: "PA-RISC 7100",
    0x90: "V30", 0x91: "Quad-Core Intel Xeon 3200",
    0x92: "Dual-Core Intel Xeon 3000", 0x93: "Quad-Core Intel Xeon 5300",
    0x94: "Dual-Core Intel Xeon 5100", 0x95: "Dual-Core Intel Xeon 5000",
    0x96: "Dual-Core Intel Xeon LV", 0x97: "Dual-Core Intel Xeon ULV",
    0x98: "Dual-Core Intel Xeon 7100", 0x99: "Quad-Core Intel Xeon 5400",
    0x9A: "Quad-Core Intel Xeon", 0x9B: "Dual-Core Intel Xeon 5200",
    0x9C: "Dual-Core Intel Xeon 7200", 0x9D: "Quad-Core Intel Xeon 7300",
    0x9E: "Quad-Core Intel Xeon 7400", 0x9F: "Multi-Core Intel Xeon 7400",
    0xA0: "Pentium III Xeon", 0xA1: "Pentium III Speedstep",
    0xA2: "Pentium 4", 0xA3: "Intel Xeon", 0xA4: "AS400",
    0xA5: "Intel Xeon MP", 0xA6: "AMD Athlon XP", 0xA7: "AMD Athlon MP",
    0xA8: "Intel Itanium 2", 0xA9: "Intel Pentium M",
    0xAA: "Intel Celeron D", 0xAB: "Intel Pentium D",
    0xAC: "Intel Pentium Extreme", 0xAD: "Intel Core Solo",
    0xAE: "Reserved (Core Duo mislabel)", 0xAF: "Intel Core2 Duo",
    0xB0: "Intel Core2 Solo", 0xB1: "Intel Core2 Extreme",
    0xB2: "Intel Core2 Quad", 0xB3: "Intel Core2 Extreme Mobile",
    0xB4: "Intel Core2 Duo Mobile", 0xB5: "Intel Core2 Solo Mobile",
    0xB6: "Intel Core i7", 0xB7: "Dual-Core Intel Celeron",
    0xB8: "IBM390", 0xB9: "G4", 0xBA: "G5", 0xBB: "ESA/390 G6",
    0xBC: "z/Architecture", 0xBD: "Intel Core i5", 0xBE: "Intel Core i3",
    0xBF: "Intel Core i9",
    0xC0: "AMD C26xx", 0xC1: "AMD C46xx", 0xC2: "AMD C56xx",
    0xC8: "VIA C7-M", 0xC9: "VIA C7-D", 0xCA: "VIA C7",
    0xCB: "VIA Eden", 0xCC: "Multi-Core Intel Xeon",
    0xCD: "Dual-Core Intel Xeon 3xxx", 0xCE: "Quad-Core Intel Xeon 3xxx",
    0xCF: "VIA Nano", 0xD0: "Dual-Core Intel Xeon 5xxx",
    0xD1: "Quad-Core Intel Xeon 5xxx", 0xD3: "Dual-Core Intel Xeon 7xxx",
    0xD4: "Quad-Core Intel Xeon 7xxx", 0xD5: "Multi-Core Intel Xeon 7xxx",
    0xD6: "Multi-Core Intel Xeon 3400",
    0xD8: "AMD Opteron 3000", 0xD9: "AMD Sempron II",
    0xDA: "Embedded AMD Opteron Quad-Core",
    0xDB: "AMD Phenom Triple-Core", 0xDC: "AMD Turion Ultra Dual-Core Mobile",
    0xDD: "AMD Turion Dual-Core Mobile", 0xDE: "AMD Athlon Dual-Core",
    0xDF: "AMD Sempron SI", 0xE0: "AMD Phenom II",
    0xE1: "AMD Athlon II", 0xE2: "Six-Core AMD Opteron",
    0xE3: "AMD Sempron M", 0xE4: "Intel i860", 0xE5: "Intel i960",
    0xF0: "ARMv7", 0xF1: "ARMv8", 0xF2: "ARMv9",
    0xFA: "SH-3", 0xFB: "SH-4", 0xFC: "ARM", 0xFD: "StrongARM",
    0xFE: "6x86", 0xFF: "MediaGX",
}


def processor_family(code: int) -> str:
    if code == 0xFE:
        return "Family 2 field applies"
    return _lookup(PROCESSOR_FAMILIES, code, "processor family")


PROCESSOR_UPGRADES = {
    0x01: "Other", 0x02: "Unknown", 0x03: "Daughter Board",
    0x04: "ZIF Socket", 0x05: "Replaceable Piggy Back",
    0x06: "None", 0x07: "LIF Socket", 0x08: "Slot 1", 0x09: "Slot 2",
    0x0A: "370-pin socket", 0x0B: "Slot A", 0x0C: "Slot M",
    0x0D: "Socket 423", 0x0E: "Socket A (Socket 462)",
    0x0F: "Socket 478", 0x10: "Socket 754", 0x11: "Socket 940",
    0x12: "Socket 939", 0x13: "Socket mPGA604", 0x14: "Socket LGA771",
    0x15: "Socket LGA775", 0x16: "Socket S1", 0x17: "Socket AM2",
    0x18: "Socket F (1207)", 0x19: "Socket LGA1366",
    0x1A: "Socket G34", 0x1B: "Socket AM3", 0x1C: "Socket C32",
    0x1D: "Socket LGA1156", 0x1E: "Socket LGA1567",
    0x1F: "Socket PGA988A", 0x20: "Socket BGA1288",
    0x21: "Socket rPGA988B", 0x22: "Socket BGA1023",
    0x23: "Socket BGA1224", 0x24: "Socket BGA1155",
    0x25: "Socket LGA1356", 0x26: "Socket LGA2011",
    0x27: "Socket FS1", 0x28: "Socket FS2", 0x29: "Socket FM1",
    0x2A: "Socket FM2", 0x2B: "Socket LGA2011-3",
    0x2C: "Socket LGA1356-3", 0x2D: "Socket LGA1150",
    0x2E: "Socket BGA1168", 0x2F: "Socket BGA1234",
    0x30: "Socket BGA1364", 0x31: "Socket AM4",
    0x32: "Socket LGA1151", 0x33: "Socket BGA1356",
    0x34: "Socket BGA1440", 0x35: "Socket BGA1515",
    0x36: "Socket LGA3647-1", 0x37: "Socket SP3",
    0x38: "Socket SP3r2", 0x39: "Socket LGA2066",
    0x3A: "Socket BGA1392", 0x3B: "Socket BGA1510",
    0x3C: "Socket BGA1528", 0x3D: "Socket LGA4189",
    0x3E: "Socket LGA1200", 0x3F: "Socket LGA4677",
    0x40: "Socket LGA1700", 0x41: "Socket BGA1744",
    0x42: "Socket BGA1781", 0x43: "Socket BGA1211",
    0x44: "Socket BGA2422", 0x45: "Socket LGA1211",
    0x46: "Socket LGA2422", 0x47: "Socket LGA5773",
    0x48: "Socket BGA5773", 0x49: "Socket AM5",
    0x4A: "Socket SP5", 0x4B: "Socket SP6",
    0x4C: "Socket BGA883", 0x4D: "Socket BGA1190",
    0x4E: "Socket BGA4129", 0x4F: "Socket LGA4710",
    0x50: "Socket LGA7529", 0x51: "Socket BGA1964",
    0x52: "Socket BGA1792", 0x53: "Socket BGA2049",
    0x54: "Socket BGA2551", 0x55: "Socket LGA4710",
    0x56: "Socket LGA7529",
}


def processor_upgrade(code: int) -> str:
    return _lookup(PROCESSOR_UPGRADES, code, "processor upgrade")


MEMORY_DEVICE_TYPES = {
    0x01: "Other", 0x02: "Unknown", 0x03: "DRAM", 0x04: "EDRAM",
    0x05: "VRAM", 0x06: "SRAM", 0x07: "RAM", 0x08: "ROM", 0x09: "Flash",
    0x0A: "EEPROM", 0x0B: "FEPROM", 0x0C: "EPROM", 0x0D: "CDRAM",
    0x0E: "3DRAM", 0x0F: "SDRAM", 0x10: "SGRAM", 0x11: "RDRAM",
    0x12: "DDR", 0x13: "DDR2", 0x14: "DDR2 FB-DIMM", 0x18: "DDR3",
    0x19: "FBD2", 0x1A: "DDR4", 0x1B: "LPDDR", 0x1C: "LPDDR2",
    0x1D: "LPDDR3", 0x1E: "LPDDR4", 0x1F: "Logical non-volatile device",
    0x20: "HBM", 0x21: "HBM2", 0x22: "DDR5", 0x23: "LPDDR5",
    0x24: "HBM3",
}


def memory_device_type(code: int) -> str:
    return _lookup(MEMORY_DEVICE_TYPES, code, "memory type")


MEMORY_FORM_FACTORS = {
    0x01: "Other", 0x02: "Unknown", 0x03: "SIMM", 0x04: "SIP",
    0x05: "Chip", 0x06: "DIP", 0x07: "ZIP", 0x08: "Proprietary Card",
    0x09: "DIMM", 0x0A: "TSOP", 0x0B: "Row of chips", 0x0C: "RIMM",
    0x0D: "SODIMM", 0x0E: "SRIMM", 0x0F: "FB-DIMM", 0x10: "Die",
    0x11: "CAMM",
}


def memory_form_factor(code: int) -> str:
    return _lookup(MEMORY_FORM_FACTORS, code, "form factor")


MEMORY_ARRAY_LOCATIONS = {
    0x01: "Other", 0x02: "Unknown", 0x03: "System board or motherboard",
    0x04: "ISA add-on card", 0x05: "EISA add-on card", 0x06: "PCI add-on card",
    0x07: "MCA add-on card", 0x08: "PCMCIA add-on card",
    0x09: "Proprietary add-on card", 0x0A: "NuBus", 0xA0: "PC-98/C20 add-on card",
    0xA1: "PC-98/C24 add-on card", 0xA2: "PC-98/E add-on card",
    0xA3: "PC-98/Local bus add-on card", 0xA4: "CXL add-on card",
}


def memory_array_location(code: int) -> str:
    return _lookup(MEMORY_ARRAY_LOCATIONS, code, "location")


MEMORY_ARRAY_USES = {
    0x01: "Other", 0x02: "Unknown", 0x03: "System memory",
    0x04: "Video memory", 0x05: "Flash memory", 0x06: "Non-volatile RAM",
    0x07: "Cache memory",
}


def memory_array_use(code: int) -> str:
    return _lookup(MEMORY_ARRAY_USES, code, "use")


MEMORY_ERROR_CORRECTIONS = {
    0x01: "Other", 0x02: "Unknown", 0x03: "None", 0x04: "Parity",
    0x05: "Single-bit ECC", 0x06: "Multi-bit ECC", 0x07: "CRC",
}


def memory_error_correction(code: int) -> str:
    return _lookup(MEMORY_ERROR_CORRECTIONS, code, "error correction")


PORT_CONNECTOR_TYPES = {
    0x00: "None", 0x01: "Centronics", 0x02: "Mini Centronics",
    0x03: "Proprietary", 0x04: "DB-25 pin male", 0x05: "DB-25 pin female",
    0x06: "DB-15 pin male", 0x07: "DB-15 pin female",
    0x08: "DB-9 pin male", 0x09: "DB-9 pin female",
    0x0A: "RJ-11", 0x0B: "RJ-45", 0x0C: "50-pin MiniSCSI",
    0x0D: "Mini-DIN", 0x0E: "Micro-DIN", 0x0F: "PS/2",
    0x10: "Infrared", 0x11: "HP-HIL", 0x12: "Access Bus (USB)",
    0x13: "SSA SCSI", 0x14: "Circular DIN-8 male",
    0x15: "Circular DIN-8 female", 0x16: "On Board IDE",
    0x17: "On Board Floppy", 0x18: "9-pin Dual Inline (pin 10 cut)",
    0x19: "25-pin Dual Inline (pin 26 cut)", 0x1A: "50-pin Dual Inline",
    0x1B: "68-pin Dual Inline", 0x1C: "On Board Sound Input from CD-ROM",
    0x1D: "Mini-Centronics Type-14", 0x1E: "Mini-Centronics Type-26",
    0x1F: "Mini-jack (headphones)", 0x20: "BNC", 0x21: "1394",
    0x22: "SAS/SATA Plug Receptacle", 0x23: "USB Type-C",
    0xA0: "PC-98", 0xA1: "PC-98Hireso", 0xA2: "PC-H98",
    0xA3: "PC-98Note", 0xA4: "PC-98Full", 0xFF: "Other",
}


def port_connector_type(code: int) -> str:
    return _lookup(PORT_CONNECTOR_TYPES, code, "connector type")


PORT_TYPES = {
    0x00: "None", 0x01: "Parallel Port XT/AT Compatible",
    0x02: "Parallel Port PS/2", 0x03: "Parallel Port ECP",
    0x04: "Parallel Port EPP", 0x05: "Parallel Port ECP/EPP",
    0x06: "Serial Port XT/AT Compatible", 0x07: "Serial Port 16450 Compatible",
    0x08: "Serial Port 16550 Compatible", 0x09: "Serial Port 16550A Compatible",
    0x0A: "SCSI Port", 0x0B: "MIDI Port", 0x0C: "Joy Stick Port",
    0x0D: "Keyboard Port", 0x0E: "Mouse Port", 0x0F: "SSA SCSI",
    0x10: "USB", 0x11: "FireWire (IEEE P1394)", 0x12: "PCMCIA Type I",
    0x13: "PCMCIA Type II", 0x14: "PCMCIA Type III", 0x15: "Cardbus",
    0x16: "Access Bus Port", 0x17: "SCSI II", 0x18: "SCSI Wide",
    0x19: "PC-98", 0x1A: "PC-98-Hireso", 0x1B: "PC-H98",
    0x1C: "Video Port", 0x1D: "Audio Port", 0x1E: "Modem Port",
    0x1F: "Network Port", 0x20: "SATA", 0x21: "SAS",
    0x22: "MFDP (Multi-Function Display Port)", 0x23: "Thunderbolt",
    0xA0: "8251 Compatible", 0xA1: "8251 FIFO Compatible",
    0xFF: "Other",
}


def port_type(code: int) -> str:
    return _lookup(PORT_TYPES, code, "port type")


SLOT_TYPES = {
    0x01: "Other", 0x02: "Unknown", 0x03: "ISA", 0x04: "MCA",
    0x05: "EISA", 0x06: "PCI", 0x07: "PC Card (PCMCIA)", 0x08: "VL-VESA",
    0x09: "Proprietary", 0x0A: "Processor Card Slot",
    0x0B: "Proprietary Memory Card Slot", 0x0C: "I/O Riser Card Slot",
    0x0D: "NuBus", 0x0E: "PCI-66", 0x0F: "AGP", 0x10: "AGP 2X",
    0x11: "AGP 4X", 0x12: "PCI-X", 0x13: "AGP 8X",
    0x14: "M.2 Socket 1-DP", 0x15: "M.2 Socket 1-SD",
    0x16: "M.2 Socket 2", 0x17: "M.2 Socket 3",
    0x18: "MXM Type I", 0x19: "MXM Type II", 0x1A: "MXM Type III",
    0x1B: "MXM Type III-HE", 0x1C: "MXM Type IV",
    0x1D: "MXM 3.0 Type A", 0x1E: "MXM 3.0 Type B",
    0x1F: "PCI Express Gen 2 SFF-8639", 0x20: "PCI Express Gen 3 SFF-8639",
    0x21: "PCI Express Mini 52-pin (CEM spec) with bottom-side keep-outs",
    0x22: "PCI Express Mini 52-pin without bottom-side keep-outs",
    0x23: "PCI Express Mini 76-pin",
    0x24: "PCI Express 5", 0x25: "Enterprise and Datacenter 1U E1",
    0x26: "Enterprise and Datacenter 3\" E3",
    0x30: "CXL Flexbus 1.0", 0xA0: "PC-98/C20", 0xA1: "PC-98/C24",
    0xA2: "PC-98/E", 0xA3: "PC-98/Local Bus", 0xA4: "PC-98/Card",
    0xA5: "PCI Express", 0xA6: "PCI Express x1", 0xA7: "PCI Express x2",
    0xA8: "PCI Express x4", 0xA9: "PCI Express x8", 0xAA: "PCI Express x16",
    0xAB: "PCI Express Gen 2", 0xAC: "PCI Express Gen 2 x1",
    0xAD: "PCI Express Gen 2 x2", 0xAE: "PCI Express Gen 2 x4",
    0xAF: "PCI Express Gen 2 x8", 0xB0: "PCI Express Gen 2 x16",
    0xB1: "PCI Express Gen 3", 0xB2: "PCI Express Gen 3 x1",
    0xB3: "PCI Express Gen 3 x2", 0xB4: "PCI Express Gen 3 x4",
    0xB5: "PCI Express Gen 3 x8", 0xB6: "PCI Express Gen 3 x16",
    0xB8: "PCI Express Gen 4", 0xB9: "PCI Express Gen 4 x1",
    0xBA: "PCI Express Gen 4 x2", 0xBB: "PCI Express Gen 4 x4",
    0xBC: "PCI Express Gen 4 x8", 0xBD: "PCI Express Gen 4 x16",
    0xBE: "PCI Express Gen 5", 0xBF: "PCI Express Gen 5 x1",
    0xC0: "PCI Express Gen 5 x2", 0xC1: "PCI Express Gen 5 x4",
    0xC2: "PCI Express Gen 5 x8", 0xC3: "PCI Express Gen 5 x16",
    0xC4: "PCI Express Gen 6+", 0xC5: "Enterprise and Datacenter 1U E1",
    0xC6: "Enterprise and Datacenter 3\" E3", 0xE0: "CXL (CXL Flexbus 1.0)",
}


def slot_type(code: int) -> str:
    return _lookup(SLOT_TYPES, code, "slot type")


SLOT_USAGE = {
    0x01: "Other", 0x02: "Unknown", 0x03: "Available",
    0x04: "In Use", 0x05: "Unavailable",
}


def slot_usage(code: int) -> str:
    return _lookup(SLOT_USAGE, code, "slot usage")


SLOT_DATA_BUS_WIDTHS = {
    0x01: "Other", 0x02: "Unknown", 0x03: "8 bit", 0x04: "16 bit",
    0x05: "32 bit", 0x06: "64 bit", 0x07: "128 bit",
    0x08: "1x or x1", 0x09: "2x or x2", 0x0A: "4x or x4",
    0x0B: "8x or x8", 0x0C: "12x or x12", 0x0D: "16x or x16",
    0x0E: "32x or x32",
}


def slot_data_bus_width(code: int) -> str:
    return _lookup(SLOT_DATA_BUS_WIDTHS, code, "bus width")


CACHE_SRAM_TYPE_BITS = {
    0: "Other", 1: "Unknown", 2: "Non-Burst", 3: "Burst",
    4: "Pipeline Burst", 5: "Synchronous", 6: "Asynchronous",
}


def cache_sram_types(word: int) -> str:
    names = [name for bit, name in CACHE_SRAM_TYPE_BITS.items() if word & (1 << bit)]
    return ", ".join(names) if names else "None"


CACHE_ERROR_CORRECTIONS = {
    0x01: "Other", 0x02: "Unknown", 0x03: "None", 0x04: "Parity",
    0x05: "Single-bit ECC", 0x06: "Multi-bit ECC",
}


def cache_error_correction(code: int) -> str:
    return _lookup(CACHE_ERROR_CORRECTIONS, code, "error correction")


CACHE_SYSTEM_TYPES = {
    0x01: "Other", 0x02: "Unknown", 0x03: "Instruction", 0x04: "Data",
    0x05: "Unified",
}


def cache_system_type(code: int) -> str:
    return _lookup(CACHE_SYSTEM_TYPES, code, "cache type")


CACHE_ASSOCIATIVITY = {
    0x01: "Other", 0x02: "Unknown", 0x03: "Direct Mapped",
    0x04: "2-way Set-Associative", 0x05: "4-way Set-Associative",
    0x06: "Fully Associative", 0x07: "8-way Set-Associative",
    0x08: "16-way Set-Associative", 0x09: "12-way Set-Associative",
    0x0A: "24-way Set-Associative", 0x0B: "32-way Set-Associative",
    0x0C: "48-way Set-Associative", 0x0D: "64-way Set-Associative",
    0x0E: "20-way Set-Associative",
}


def cache_associativity(code: int) -> str:
    return _lookup(CACHE_ASSOCIATIVITY, code, "associativity")


HARDWARE_SECURITY_STATUS = {
    0b00: "Disabled", 0b01: "Enabled", 0b10: "Not Implemented",
    0b11: "Unknown",
}


def hw_security_status(bits: int) -> str:
    return HARDWARE_SECURITY_STATUS.get(bits & 0b11, "Unknown")


TPM_VENDOR_IDS = {
    "AMD ": "AMD", "ATML": "Atmel", "BRCM": "Broadcom", "IBM ": "IBM",
    "IFX ": "Infineon", "INTC": "Intel", "LEN ": "Lenovo", "NSM ": "National Semiconductor",
    "NTZ ": "Nationz", "NTC ": "Nuvoton Technology", "QCOM": "Qualcomm",
    "SMSC": "SMSC", "STM ": "ST Microelectronics", "SMSN": "Samsung",
    "SNS ": "Sinosun", "TXN ": "Texas Instruments", "WEC ": "Winbond",
    "ROCC": "Fuzhou Rockchip", "GOOG": "Google", "MSFT": "Microsoft",
}


def tpm_vendor(ascii_id: str) -> str:
    return TPM_VENDOR_IDS.get(ascii_id, ascii_id.strip() or "Unknown")


BOOT_UP_STATES = {
    0x01: "Other", 0x02: "Unknown", 0x03: "Safe", 0x04: "Warning",
    0x05: "Critical", 0x06: "Non-recoverable",
}


def state_type(code: int) -> str:
    return _lookup(BOOT_UP_STATES, code, "state")


SECURITY_STATUS = {
    0x01: "Other", 0x02: "Unknown", 0x03: "None",
    0x04: "External interface locked out", 0x05: "External interface enabled",
}


def security_status(code: int) -> str:
    return _lookup(SECURITY_STATUS, code, "security status")


ONBOARD_DEVICE_TYPES = {
    0x01: "Other", 0x02: "Unknown", 0x03: "Video", 0x04: "SCSI Controller",
    0x05: "Ethernet", 0x06: "Token Ring", 0x07: "Sound",
    0x08: "PATA Controller", 0x09: "SATA Controller", 0x0A: "SAS Controller",
    0x0B: "Wireless LAN", 0x0C: "Bluetooth", 0x0D: "WWAN",
    0x0E: "eMMC", 0x0F: "NVMe Controller", 0x10: "UFS Controller",
}


def onboard_device_type(code: int) -> str:
    return _lookup(ONBOARD_DEVICE_TYPES, code & 0x7F, "device type")


BOARD_TYPES = {
    0x01: "Unknown", 0x02: "Other", 0x03: "Server Blade",
    0x04: "Connectivity Switch", 0x05: "System Management Module",
    0x06: "Processor Module", 0x07: "I/O Module",
    0x08: "Memory Module", 0x09: "Daughter Board", 0x0A: "Motherboard",
    0x0B: "Processor/Memory Module", 0x0C: "Processor/IO Module",
    0x0D: "Interconnect Board",
}


def board_type(code: int) -> str:
    return _lookup(BOARD_TYPES, code, "board type")


IPMI_INTERFACE_TYPES = {
    0x00: "Unknown", 0x01: "KCS (Keyboard Control Style)",
    0x02: "SMIC (Server Management Interface Chip)",
    0x03: "BT (Block Transfer)", 0x04: "SSIF (SMBus System Interface)",
}


def ipmi_interface_type(code: int) -> str:
    return _lookup(IPMI_INTERFACE_TYPES, code, "IPMI interface type")


POWER_SUPPLY_UNIT_GROUP = {}


def bios_characteristics(qword: int) -> list[str]:
    bits = {
        3: "ISA is supported", 4: "MCA is supported", 5: "EISA is supported",
        6: "PCI is supported", 7: "PC Card (PCMCIA) is supported",
        8: "PNP is supported", 9: "APM is supported",
        10: "BIOS is upgradeable (Flash)", 11: "BIOS shadowing is allowed",
        12: "VL-VESA is supported", 13: "ESCD support is available",
        14: "Boot from CD is supported", 15: "Selectable boot is supported",
        16: "BIOS ROM is socketed", 17: "Boot from PC Card (PCMCIA) is supported",
        18: "EDD is supported",
        19: "Japanese floppy for NEC 9800 1.2 MB is supported",
        20: "Japanese floppy for Toshiba 1.2 MB is supported",
        21: "5.25\"/360 KB floppy is supported",
        22: "5.25\"/1.2 MB floppy is supported",
        23: "3.5\"/720 KB floppy is supported",
        24: "3.5\"/2.88 MB floppy is supported",
        25: "Print screen service is supported",
        26: "8042 keyboard services are supported",
        27: "Serial services are supported",
        28: "Printer services are supported",
        29: "CGA/mono video services are supported",
        30: "NEC PC-98",
    }
    return [desc for bit, desc in bits.items() if qword & (1 << bit)]


def bios_characteristics_ext1(byte: int) -> list[str]:
    bits = {
        0: "ACPI is supported", 1: "USB Legacy is supported",
        2: "AGP is supported", 3: "I2O boot is supported",
        4: "LS-120 SuperDisk boot is supported",
        5: "ATAPI ZIP drive boot is supported",
        6: "1394 boot is supported", 7: "Smart battery is supported",
    }
    return [desc for bit, desc in bits.items() if byte & (1 << bit)]


def bios_characteristics_ext2(byte: int) -> list[str]:
    bits = {
        0: "BIOS Boot Specification is supported",
        1: "Function key-initiated network boot is supported",
        2: "Targeted content distribution is supported",
        3: "UEFI Specification is supported",
        4: "SMBIOS table describes a virtual machine",
        5: "Manufacturing mode is supported",
        6: "Manufacturing mode is enabled",
    }
    return [desc for bit, desc in bits.items() if byte & (1 << bit)]
