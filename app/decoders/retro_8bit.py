OPS_6502_BASE = {
    0x00: ("BRK", "imp", 1), 0x01: ("ORA", "izx", 2), 0x05: ("ORA", "zp", 2), 0x06: ("ASL", "zp", 2),
    0x08: ("PHP", "imp", 1), 0x09: ("ORA", "imm", 2), 0x0A: ("ASL", "acc", 1), 0x0D: ("ORA", "abs", 3),
    0x0E: ("ASL", "abs", 3), 0x10: ("BPL", "rel", 2), 0x11: ("ORA", "izy", 2), 0x15: ("ORA", "zpx", 2),
    0x16: ("ASL", "zpx", 2), 0x18: ("CLC", "imp", 1), 0x19: ("ORA", "aby", 3), 0x1D: ("ORA", "abx", 3),
    0x1E: ("ASL", "abx", 3), 0x20: ("JSR", "abs", 3), 0x21: ("AND", "izx", 2), 0x24: ("BIT", "zp", 2),
    0x25: ("AND", "zp", 2), 0x26: ("ROL", "zp", 2), 0x28: ("PLP", "imp", 1), 0x29: ("AND", "imm", 2),
    0x2A: ("ROL", "acc", 1), 0x2C: ("BIT", "abs", 3), 0x2D: ("AND", "abs", 3), 0x2E: ("ROL", "abs", 3),
    0x30: ("BMI", "rel", 2), 0x31: ("AND", "izy", 2), 0x35: ("AND", "zpx", 2), 0x36: ("ROL", "zpx", 2),
    0x38: ("SEC", "imp", 1), 0x39: ("AND", "aby", 3), 0x3D: ("AND", "abx", 3), 0x3E: ("ROL", "abx", 3),
    0x40: ("RTI", "imp", 1), 0x41: ("EOR", "izx", 2), 0x45: ("EOR", "zp", 2), 0x46: ("LSR", "zp", 2),
    0x48: ("PHA", "imp", 1), 0x49: ("EOR", "imm", 2), 0x4A: ("LSR", "acc", 1), 0x4C: ("JMP", "abs", 3),
    0x4D: ("EOR", "abs", 3), 0x4E: ("LSR", "abs", 3), 0x50: ("BVC", "rel", 2), 0x51: ("EOR", "izy", 2),
    0x55: ("EOR", "zpx", 2), 0x56: ("LSR", "zpx", 2), 0x58: ("CLI", "imp", 1), 0x59: ("EOR", "aby", 3),
    0x5D: ("EOR", "abx", 3), 0x5E: ("LSR", "abx", 3), 0x60: ("RTS", "imp", 1), 0x61: ("ADC", "izx", 2),
    0x65: ("ADC", "zp", 2), 0x66: ("ROR", "zp", 2), 0x68: ("PLA", "imp", 1), 0x69: ("ADC", "imm", 2),
    0x6A: ("ROR", "acc", 1), 0x6C: ("JMP", "ind", 3), 0x6D: ("ADC", "abs", 3), 0x6E: ("ROR", "abs", 3),
    0x70: ("BVS", "rel", 2), 0x71: ("ADC", "izy", 2), 0x75: ("ADC", "zpx", 2), 0x76: ("ROR", "zpx", 2),
    0x78: ("SEI", "imp", 1), 0x79: ("ADC", "aby", 3), 0x7D: ("ADC", "abx", 3), 0x7E: ("ROR", "abx", 3),
    0x81: ("STA", "izx", 2), 0x84: ("STY", "zp", 2), 0x85: ("STA", "zp", 2), 0x86: ("STX", "zp", 2),
    0x88: ("DEY", "imp", 1), 0x8A: ("TXA", "imp", 1), 0x8C: ("STY", "abs", 3), 0x8D: ("STA", "abs", 3),
    0x8E: ("STX", "abs", 3), 0x90: ("BCC", "rel", 2), 0x91: ("STA", "izy", 2), 0x94: ("STY", "zpx", 2),
    0x95: ("STA", "zpx", 2), 0x96: ("STX", "zpy", 2), 0x98: ("TYA", "imp", 1), 0x99: ("STA", "aby", 3),
    0x9A: ("TXS", "imp", 1), 0x9D: ("STA", "abx", 3), 0xA0: ("LDY", "imm", 2), 0xA1: ("LDA", "izx", 2),
    0xA2: ("LDX", "imm", 2), 0xA4: ("LDY", "zp", 2), 0xA5: ("LDA", "zp", 2), 0xA6: ("LDX", "zp", 2),
    0xA8: ("TAY", "imp", 1), 0xA9: ("LDA", "imm", 2), 0xAA: ("TAX", "imp", 1), 0xAC: ("LDY", "abs", 3),
    0xAD: ("LDA", "abs", 3), 0xAE: ("LDX", "abs", 3), 0xB0: ("BCS", "rel", 2), 0xB1: ("LDA", "izy", 2),
    0xB4: ("LDY", "zpx", 2), 0xB5: ("LDA", "zpx", 2), 0xB6: ("LDX", "zpy", 2), 0xB8: ("CLV", "imp", 1),
    0xB9: ("LDA", "aby", 3), 0xBA: ("TSX", "imp", 1), 0xBC: ("LDY", "abx", 3), 0xBD: ("LDA", "abx", 3),
    0xBE: ("LDX", "aby", 3), 0xC0: ("CPY", "imm", 2), 0xC1: ("CMP", "izx", 2), 0xC4: ("CPY", "zp", 2),
    0xC5: ("CMP", "zp", 2), 0xC6: ("DEC", "zp", 2), 0xC8: ("INY", "imp", 1), 0xC9: ("CMP", "imm", 2),
    0xCA: ("DEX", "imp", 1), 0xCC: ("CPY", "abs", 3), 0xCD: ("CMP", "abs", 3), 0xCE: ("DEC", "abs", 3),
    0xD0: ("BNE", "rel", 2), 0xD1: ("CMP", "izy", 2), 0xD5: ("CMP", "zpx", 2), 0xD6: ("DEC", "zpx", 2),
    0xD8: ("CLD", "imp", 1), 0xD9: ("CMP", "aby", 3), 0xDD: ("CMP", "abx", 3), 0xDE: ("DEC", "abx", 3),
    0xE0: ("CPX", "imm", 2), 0xE1: ("SBC", "izx", 2), 0xE4: ("CPX", "zp", 2), 0xE5: ("SBC", "zp", 2),
    0xE6: ("INC", "zp", 2), 0xE8: ("INX", "imp", 1), 0xE9: ("SBC", "imm", 2), 0xEA: ("NOP", "imp", 1),
    0xEC: ("CPX", "abs", 3), 0xED: ("SBC", "abs", 3), 0xEE: ("INC", "abs", 3), 0xF0: ("BEQ", "rel", 2),
    0xF1: ("SBC", "izy", 2), 0xF5: ("SBC", "zpx", 2), 0xF6: ("INC", "zpx", 2), 0xF8: ("SED", "imp", 1),
    0xF9: ("SBC", "aby", 3), 0xFD: ("SBC", "abx", 3), 0xFE: ("INC", "abx", 3),
}

OPS_65C02_EXT = {
    **OPS_6502_BASE,
    0x80: ("BRA", "rel", 2), 0xDA: ("PHX", "imp", 1), 0xFA: ("PLX", "imp", 1),
    0x5A: ("PHY", "imp", 1), 0x7A: ("PLY", "imp", 1), 0x64: ("STZ", "zp", 2),
    0x74: ("STZ", "zpx", 2), 0x9C: ("STZ", "abs", 3), 0x9E: ("STZ", "abx", 3),
    0x14: ("TRB", "zp", 2), 0x1C: ("TRB", "abs", 3), 0x04: ("TSB", "zp", 2), 0x0C: ("TSB", "abs", 3),
}

OPS_MELPS740_EXT = {
    **OPS_65C02_EXT,
    0x3C: ("LDM", "imm_zp", 3), 0x62: ("MUL", "zpx", 2), 0xE2: ("DIV", "zpx", 2),
    0x42: ("STP", "imp", 1), 0xC2: ("WIT", "imp", 1),
}

OPS_M6800 = {
    0x01: ("NOP", "imp", 1), 0x06: ("TAP", "imp", 1), 0x07: ("TPA", "imp", 1), 0x08: ("INX", "imp", 1),
    0x09: ("DEX", "imp", 1), 0x0A: ("CLV", "imp", 1), 0x0B: ("SEV", "imp", 1), 0x0C: ("CLC", "imp", 1),
    0x0D: ("SEC", "imp", 1), 0x0E: ("CLI", "imp", 1), 0x0F: ("SEI", "imp", 1), 0x10: ("SBA", "imp", 1),
    0x11: ("CBA", "imp", 1), 0x16: ("TAB", "imp", 1), 0x17: ("TBA", "imp", 1), 0x19: ("DAA", "imp", 1),
    0x1B: ("ABA", "imp", 1), 0x20: ("BRA", "rel", 2), 0x22: ("BHI", "rel", 2), 0x23: ("BLS", "rel", 2),
    0x24: ("BCC", "rel", 2), 0x25: ("BCS", "rel", 2), 0x26: ("BNE", "rel", 2), 0x27: ("BEQ", "rel", 2),
    0x28: ("BVC", "rel", 2), 0x29: ("BVS", "rel", 2), 0x2A: ("BPL", "rel", 2), 0x2B: ("BMI", "rel", 2),
    0x2C: ("BGE", "rel", 2), 0x2D: ("BLT", "rel", 2), 0x2E: ("BGT", "rel", 2), 0x2F: ("BLE", "rel", 2),
    0x30: ("TSX", "imp", 1), 0x31: ("INS", "imp", 1), 0x32: ("PULA", "imp", 1), 0x33: ("PULB", "imp", 1),
    0x34: ("DES", "imp", 1), 0x35: ("TXS", "imp", 1), 0x36: ("PSHA", "imp", 1), 0x37: ("PSHB", "imp", 1),
    0x39: ("RTS", "imp", 1), 0x3B: ("RTI", "imp", 1), 0x3E: ("WAI", "imp", 1), 0x3F: ("SWI", "imp", 1),
    0x4F: ("CLRA", "imp", 1), 0x5F: ("CLRB", "imp", 1), 0x6E: ("JMP", "ind", 2), 0x7E: ("JMP", "ext", 3),
    0x86: ("LDAA", "imm", 2), 0x8D: ("BSR", "rel", 2), 0x8E: ("LDS", "imm", 3), 0x96: ("LDAA", "dir", 2),
    0x97: ("STAA", "dir", 2), 0xAD: ("JSR", "ind", 2), 0xB6: ("LDAA", "ext", 3), 0xB7: ("STAA", "ext", 3),
    0xBD: ("JSR", "ext", 3), 0xC6: ("LDAB", "imm", 2), 0xCE: ("LDX", "imm", 3), 0xD6: ("LDAB", "dir", 2),
    0xD7: ("STAB", "dir", 2), 0xF6: ("LDAB", "ext", 3), 0xF7: ("STAB", "ext", 3),
}

def decode_retro_8bit(data: bytes, variant: str, base_addr: int = 0x8000, max_insns: int = 0) -> list[dict]:
    is_m680x = variant.startswith("m68")
    if variant == "melps740":
        table = OPS_MELPS740_EXT
    elif variant in ("wdc65c02", "huc6280"):
        table = OPS_65C02_EXT
    elif is_m680x:
        table = OPS_M6800
    else:
        table = OPS_6502_BASE

    lines = []
    pos = 0
    n = len(data)
    while pos < n and (max_insns <= 0 or len(lines) < max_insns):
        op = data[pos]
        addr = base_addr + pos
        if op not in table:
            lines.append({"address": f"0x{addr:04X}", "bytes": f"{op:02X}", "mnemonic": ".byte", "operands": f"${op:02X}"})
            pos += 1
            continue
        mnem, mode, length = table[op]
        if pos + length > n:
            break
        raw = data[pos:pos+length]
        hex_b = " ".join(f"{b:02X}" for b in raw)

        if mode == "imp":
            ops = ""
        elif mode == "acc":
            ops = "A"
        elif mode == "imm":
            ops = f"#${raw[1]:02X}" if length == 2 else f"#${(raw[1]<<8)|raw[2]:04X}"
        elif mode == "imm_zp":
            ops = f"#${raw[1]:02X}, ${raw[2]:02X}"
        elif mode in ("zp", "dir"):
            ops = f"${raw[1]:02X}"
        elif mode == "zpx":
            ops = f"${raw[1]:02X},X"
        elif mode == "zpy":
            ops = f"${raw[1]:02X},Y"
        elif mode in ("abs", "ext"):
            target = (raw[1] | (raw[2] << 8)) if not is_m680x else ((raw[1] << 8) | raw[2])
            ops = f"${target:04X}"
        elif mode == "abx":
            target = raw[1] | (raw[2] << 8)
            ops = f"${target:04X},X"
        elif mode == "aby":
            target = raw[1] | (raw[2] << 8)
            ops = f"${target:04X},Y"
        elif mode == "ind":
            if is_m680x:
                ops = f"${raw[1]:02X},X"
            else:
                target = raw[1] | (raw[2] << 8)
                ops = f"(${target:04X})"
        elif mode == "izx":
            ops = f"(${raw[1]:02X},X)"
        elif mode == "izy":
            ops = f"(${raw[1]:02X}),Y"
        elif mode == "rel":
            disp = raw[1] if raw[1] < 128 else raw[1] - 256
            target = (addr + length + disp) & 0xFFFF
            ops = f"${target:04X}"
        else:
            ops = ""

        lines.append({"address": f"0x{addr:04X}", "bytes": hex_b, "mnemonic": mnem, "operands": ops})
        pos += length
    return lines
