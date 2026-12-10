import struct
from dataclasses import dataclass, field
from app.core.isa_registry import ISA_REGISTRY

@dataclass
class DetectionResult:
    arch_id: str
    arch_name: str
    endian: str
    bits: int
    container: str
    entry_offset: int
    confidence: str
    candidates: list[dict] = field(default_factory=list)


def _score_m68hc11(data: bytes) -> int:
    if len(data) < 256:
        return 0
    # Valid second bytes after HC11 prebytes 0x18 (Y-reg), 0x1A (CPD/Y), 0xCD (Y-ind)
    valid_18 = {0x08, 0x09, 0x1C, 0x1D, 0x1E, 0x1F, 0x30, 0x35, 0x38, 0x3A, 0x3C,
                0x60, 0x63, 0x64, 0x66, 0x67, 0x68, 0x69, 0x6A, 0x6C, 0x6D, 0x6E, 0x6F,
                0x8C, 0x8F, 0xA0, 0xA1, 0xA2, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8, 0xA9, 0xAA,
                0xAB, 0xAC, 0xAD, 0xAE, 0xAF, 0xBC, 0xCE, 0xDE, 0xDF, 0xE0, 0xE1, 0xE2,
                0xE4, 0xE5, 0xE6, 0xE7, 0xE8, 0xE9, 0xEA, 0xEB, 0xEC, 0xED, 0xEE, 0xEF,
                0xFE, 0xFF}
    valid_1a = {0x83, 0x93, 0xA3, 0xAC, 0xB3, 0xEE, 0xEF}
    valid_cd = {0xA3, 0xAC, 0xEE, 0xEF}
    hits = 0
    n = len(data) - 1
    for i in range(n):
        b0, b1 = data[i], data[i + 1]
        if (b0 == 0x18 and b1 in valid_18) or (b0 == 0x1A and b1 in valid_1a) or (b0 == 0xCD and b1 in valid_cd):
            hits += 1
    vec = (data[-2] << 8) | data[-1]
    vec_bonus = 25 if 0x8000 <= vec <= 0xFFFD else 0
    return (hits * 3) + vec_bonus

def detect_architecture(data: bytes) -> DetectionResult:
    size = len(data)
    if size == 0:
        return DetectionResult("x86_64", "Empty File", "little", 64, "Empty", 0, "Low")

    if data[:8] == b"\x00\xff\xff\xff\xff\xff\xff\x00" and size in (128, 256, 384, 512):
        return DetectionResult("x86", "EDID Display Descriptor EEPROM (Non-Code)", "little", 8, "EDID EEPROM", 0, "High")

    if data[:4] == b"\x7fELF" and size >= 52:
        ei_class = data[4]
        ei_data = data[5]
        endian = "little" if ei_data == 1 else "big"
        e_machine = struct.unpack("<H" if endian == "little" else ">H", data[18:20])[0]
        elf_map = {
            (0x03, "little"): "x86", (0x3E, "little"): "x86_64",
            (0x28, "little"): "arm32_le", (0x28, "big"): "arm32_be",
            (0xB7, "little"): "aarch64", (0x08, "little"): "mips_le",
            (0x08, "big"): "mips_be", (0xF3, "little"): "riscv64" if ei_class == 2 else "riscv32",
            (0x14, "big"): "ppc_be", (0x04, "big"): "m68k",
            (0x2A, "little"): "sh4_le", (0x02, "big"): "sparc",
            (0x5E, "little"): "xtensa", (0x5C, "big"): "or1k",
            (0x2C, "little"): "tricore", (0x53, "little"): "avr",
        }
        arch_id = elf_map.get((e_machine, endian), "arm32_le" if endian == "little" else "mips_be")
        isa = ISA_REGISTRY[arch_id]
        return DetectionResult(isa.id, isa.name, isa.endian, isa.bits, f"ELF{32 if ei_class == 1 else 64}", 0, "High")

    if data[:2] == b"MZ" and size >= 0x40:
        pe_off = struct.unpack("<I", data[0x3C:0x40])[0]
        if pe_off + 6 <= size and data[pe_off:pe_off+4] == b"PE\x00\x00":
            mach = struct.unpack("<H", data[pe_off+4:pe_off+6])[0]
            pe_map = {0x014C: "x86", 0x8664: "x86_64", 0x01C0: "arm32_le", 0x01C4: "thumb", 0xAA64: "aarch64"}
            isa = ISA_REGISTRY[pe_map.get(mach, "x86_64")]
            return DetectionResult(isa.id, isa.name, "little", isa.bits, "PE / UEFI", pe_off, "High")

    if data[0] == 0xE9 and size >= 24 and data[1] in range(1, 16):
        isa = ISA_REGISTRY["xtensa"]
        return DetectionResult(isa.id, isa.name, "little", 32, "Espressif Firmware Image", 0x18, "High")

    if data[:4] == b"\x27\x05\x19\x56" and size >= 64:
        uboot_map = {2: "arm32_le", 5: "mips_be", 7: "ppc_be", 3: "x86", 12: "m68k", 14: "sh4_le", 15: "sparc", 22: "aarch64", 26: "riscv64"}
        isa = ISA_REGISTRY[uboot_map.get(data[29], "arm32_le")]
        return DetectionResult(isa.id, isa.name, isa.endian, isa.bits, "U-Boot uImage", 64, "High")

    if data[:4] == b"NES\x1a":
        isa = ISA_REGISTRY["2a03"]
        return DetectionResult(isa.id, isa.name, "little", 8, "NES iNES ROM", 16, "High")

    if size >= 16:
        sp, reset = struct.unpack("<II", data[:8])
        if (0x10000000 <= sp <= 0x20100000) and (reset & 1) == 1 and (0x00000010 <= reset < 0x20000000):
            entry = reset & ~1
            isa = ISA_REGISTRY["thumb"]
            return DetectionResult(isa.id, isa.name, "little", 32, "ARM Cortex-M Vector Table", entry if entry < size else 0, "High")

    sample = data[:min(size, 65536)]
    scores = {k: 0 for k in ("arm32_le", "thumb", "aarch64", "mips_be", "mips_le", "x86", "x86_64", "6502", "65c02", "melps740", "m6800", "m68hc11", "m6809", "z80", "i8051", "avr")}

    for i in range(0, len(sample) - 4, 4):
        w_le = struct.unpack("<I", sample[i:i+4])[0]
        w_be = struct.unpack(">I", sample[i:i+4])[0]
        if (w_le >> 28) == 0xE:
            scores["arm32_le"] += 2
        if w_le in (0xE12FFF1E, 0xE92D4010, 0xE92D4800):
            scores["arm32_le"] += 25
        if w_le == 0xD65F03C0 or (w_le & 0xFFC003FF) == 0xA9007BFD:
            scores["aarch64"] += 35
        if w_be == 0x03E00008:
            scores["mips_be"] += 40
        if w_le == 0x03E00008:
            scores["mips_le"] += 40

    for i in range(0, len(sample) - 2, 2):
        hw = struct.unpack("<H", sample[i:i+2])[0]
        if (hw & 0xFF00) == 0xB500 or hw == 0x4770:
            scores["thumb"] += 15
        if hw == 0x9508:
            scores["avr"] += 18

    scores["6502"] += sample.count(b"\x60") * 4 + sample.count(b"\x20") * 3 + sample.count(b"\xa9") * 2
    scores["65c02"] += sample.count(b"\x80") * 4 + sample.count(b"\xda") * 4 + sample.count(b"\x5a") * 4
    scores["melps740"] += sample.count(b"\x3c") * 5 + sample.count(b"\x62") * 5
    scores["m6800"] += sample.count(b"\x39") * 5 + sample.count(b"\xbd") * 4 + sample.count(b"\x86") * 2
    scores["m68hc11"] += sample.count(b"\x18") * 5 + sample.count(b"\x39") * 4
    scores["m6809"] += sample.count(b"\x39") * 4 + sample.count(b"\x10") * 3 + sample.count(b"\x1f") * 4
    scores["z80"] += sample.count(b"\xc9") * 4 + sample.count(b"\xcd") * 3 + sample.count(b"\xed") * 3
    scores["i8051"] += sample.count(b"\x22") * 5 + sample.count(b"\x12") * 4 + sample.count(b"\x90") * 3
    scores["x86"] += sample.count(b"\x55\x89\xe5") * 25 + sample.count(b"\xc3") * 2
    scores["x86_64"] += sample.count(b"\x55\x48\x89\xe5") * 35 + sample.count(b"\x48\x83\xec") * 10

    ranked = sorted(scores.items(), key=lambda x: x[1], reverse=True)
    best_id, best_score = ranked[0]
    if best_score == 0:
        best_id = "arm32_le"

    isa = ISA_REGISTRY[best_id]
    candidates = [{"arch_id": k, "name": ISA_REGISTRY[k].name, "score": v} for k, v in ranked[:5] if v > 0]
    conf = "Medium" if best_score >= 40 else "Low (Raw Heuristic)"
    if _score_m68hc11(data) >= 40 and isa.id in ("m6800", "m6809", "m68hc11"):
        isa = ISA_REGISTRY.get("m68hc11", isa); conf = "High"
    return DetectionResult(isa.id, isa.name, isa.endian, isa.bits, "Raw Binary Blob", 0, conf, candidates)
