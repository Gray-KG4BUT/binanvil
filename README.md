# BinAnvil

Open-source, self-hosted web-based firmware analyzer, universal multi-architecture disassembler/decompiler, and embedded OS forensics workbench.

## Features
- **Universal ISA & Endianness Auto-Detection:** ELF, PE/UEFI, ESP32/8266, U-Boot `uImage`, ARM/Thumb/AArch64, x86/x64, MIPS, RISC-V, Xtensa, OpenRISC, PowerPC, SuperH, SPARC, Z80, 8051, AVR, PIC, plus the complete **6502** (NMOS, 65C02, 65816, MELPS 740, HuC6280, Ricoh 2A03) and **Motorola 6800** (6800, 6801/03, 6809/6309, 68HC05/08, 68HC11, 68HC12) families.
- **Forensics & Media Carving:** Embedded PNG/JPEG/BMP/GIF images, WAV/OGG/MP3/AU audio with raw PCM sample-rate encoding, EDID 1.3/1.4 display EEPROMs, Windows ACPI `MSDM` BIOS keys, PEM certs, and `/etc/shadow` hashes.
- **Embedded Linux Unpacking:** U-Boot `uImage`, Flattened Device Trees (`.dtb`), ARM `zImage`, SquashFS, CPIO `initramfs`, and JFFS2 extraction with rootfs auditing.

## Quick Start
```bash
docker compose up -d --build
ip a
g
g
g
g
g

cat << 'EOF' > /opt/binanvil/app/core/isa_registry.py
from dataclasses import dataclass
from typing import Optional

@dataclass(frozen=True)
class ISADefinition:
id: str
name: str
family: str
endian: str          # "little", "big", or "bi"
bits: int
backend: str         # "capstone", "rizin", or "custom_py"
backend_arch: str
backend_mode: Optional[str] = None

ISA_REGISTRY: dict[str, ISADefinition] = {
# --- 6502 & All Derivatives ---
"6502":       ISADefinition("6502", "MOS 6502 (NMOS + Undocumented)", "6502", "little", 8, "custom_py", "mos6502"),
"65c02":      ISADefinition("65c02", "WDC / Rockwell 65C02", "6502", "little", 8, "custom_py", "wdc65c02"),
"65816":      ISADefinition("65816", "WDC 65816 (16-bit)", "6502", "little", 16, "rizin", "65816"),
"melps740":   ISADefinition("melps740", "Mitsubishi MELPS 740 (M37451)", "6502", "little", 8, "custom_py", "melps740"),
"huc6280":    ISADefinition("huc6280", "Hudson HuC6280", "6502", "little", 8, "custom_py", "huc6280"),
"2a03":       ISADefinition("2a03", "Ricoh 2A03 / 2A07 (NES)", "6502", "little", 8, "custom_py", "ricoh2a03"),

# --- Motorola 6800 & All Derivatives ---
"m6800":      ISADefinition("m6800", "Motorola 6800 / 6802 / 6808", "m680x", "big", 8, "custom_py", "m6800"),
"m6801":      ISADefinition("m6801", "Motorola 6801 / 6803", "m680x", "big", 8, "rizin", "m680x", "6803"),
"m6809":      ISADefinition("m6809", "Motorola 6809 / Hitachi 6309", "m680x", "big", 8, "rizin", "m6809"),
"m68hc05":    ISADefinition("m68hc05", "Motorola 68HC05 / 68HC08", "m680x", "big", 8, "custom_py", "m68hc08"),
"m68hc11":    ISADefinition("m68hc11", "Motorola 68HC11", "m680x", "big", 8, "rizin", "m680x", "6811"),
"m68hc12":    ISADefinition("m68hc12", "Motorola 68HC12 / HCS12", "m680x", "big", 16, "rizin", "m680x", "6812"),

# --- 8-Bit & Classic Embedded MCUs ---
"z80":        ISADefinition("z80", "Zilog Z80 / GameBoy LR35902", "z80", "little", 8, "rizin", "z80"),
"i8051":      ISADefinition("i8051", "Intel 8051 / MCS-51", "8051", "big", 8, "rizin", "8051"),
"avr":        ISADefinition("avr", "Atmel / Microchip AVR", "avr", "little", 8, "rizin", "avr"),
"pic14":      ISADefinition("pic14", "Microchip PIC12 / PIC16 (14-bit)", "pic", "little", 8, "rizin", "pic", "pic14"),
"pic18":      ISADefinition("pic18", "Microchip PIC18 (16-bit)", "pic", "little", 8, "rizin", "pic", "pic18"),
"stm8":       ISADefinition("stm8", "STMicroelectronics STM8", "stm8", "big", 8, "rizin", "stm8"),

# --- ARM Family ---
"arm32_le":   ISADefinition("arm32_le", "ARM32 (Little Endian)", "arm", "little", 32, "capstone", "CS_ARCH_ARM", "CS_MODE_ARM"),
"arm32_be":   ISADefinition("arm32_be", "ARM32 (Big Endian)", "arm", "big", 32, "capstone", "CS_ARCH_ARM", "CS_MODE_ARM|CS_MODE_BIG_ENDIAN"),
"thumb":      ISADefinition("thumb", "ARM Thumb / Cortex-M", "arm", "little", 32, "capstone", "CS_ARCH_ARM", "CS_MODE_THUMB"),
"aarch64":    ISADefinition("aarch64", "ARM64 / AArch64", "arm", "little", 64, "capstone", "CS_ARCH_ARM64", "CS_MODE_ARM"),

# --- Modern & 16/32/64-Bit Architectures ---
"x86":        ISADefinition("x86", "Intel / AMD x86 (32-bit)", "x86", "little", 32, "capstone", "CS_ARCH_X86", "CS_MODE_32"),
"x86_64":     ISADefinition("x86_64", "Intel / AMD x86-64", "x86", "little", 64, "capstone", "CS_ARCH_X86", "CS_MODE_64"),
"mips_le":    ISADefinition("mips_le", "MIPS32 (Little Endian)", "mips", "little", 32, "capstone", "CS_ARCH_MIPS", "CS_MODE_MIPS32"),
"mips_be":    ISADefinition("mips_be", "MIPS32 (Big Endian)", "mips", "big", 32, "capstone", "CS_ARCH_MIPS", "CS_MODE_MIPS32|CS_MODE_BIG_ENDIAN"),
"mips16":     ISADefinition("mips16", "MIPS16e Compressed", "mips", "little", 16, "rizin", "mips", "16"),
"riscv32":    ISADefinition("riscv32", "RISC-V (32-bit)", "riscv", "little", 32, "capstone", "CS_ARCH_RISCV", "CS_MODE_RISCV32"),
"riscv64":    ISADefinition("riscv64", "RISC-V (64-bit)", "riscv", "little", 64, "capstone", "CS_ARCH_RISCV", "CS_MODE_RISCV64"),
"ppc_be":     ISADefinition("ppc_be", "PowerPC (Big Endian)", "ppc", "big", 32, "capstone", "CS_ARCH_PPC", "CS_MODE_32|CS_MODE_BIG_ENDIAN"),
"m68k":       ISADefinition("m68k", "Motorola 68000 / ColdFire", "m68k", "big", 32, "capstone", "CS_ARCH_M68K", "CS_MODE_BIG_ENDIAN"),
"sh4_le":     ISADefinition("sh4_le", "Hitachi / Renesas SuperH SH-4", "sh", "little", 32, "capstone", "CS_ARCH_SH", "CS_MODE_SH4"),
"sparc":      ISADefinition("sparc", "SPARC (Big Endian)", "sparc", "big", 32, "capstone", "CS_ARCH_SPARC", "CS_MODE_BIG_ENDIAN"),

# --- Specialty & Console/IoT Cores ---
"xtensa":     ISADefinition("xtensa", "Tensilica Xtensa (ESP32 / ESP8266)", "xtensa", "little", 32, "rizin", "xtensa"),
"or1k":       ISADefinition("or1k", "OpenRISC 1000 (or1k)", "or1k", "big", 32, "rizin", "or1k"),
"tricore":    ISADefinition("tricore", "Infineon TriCore (Automotive ECU)", "tricore", "little", 32, "rizin", "tricore"),
"tms320":     ISADefinition("tms320", "TI TMS320 C54x/C55x DSP", "dsp", "little", 16, "rizin", "tms320"),
"v850":       ISADefinition("v850", "NEC / Renesas V850", "v850", "little", 32, "rizin", "v850"),
}
