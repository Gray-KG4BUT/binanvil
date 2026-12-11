# BinAnvil

Web firmware analyzer, multi-architecture disassembler, and embedded OS forensics workbench powered by Python, FastAPI, Capstone, and static Rizin (`v0.7.4`).

# EVERYONE!!!
you can now access it via binanvil.com
## Overview

- **Architecture & Endianness Detection:** Heuristic and structural detection across retro/8-bit, embedded, and desktop/server ISAs (including Motorola 6800 / 68HC11, 6502/MELPS 740, Z80, AVR, PIC, x86/x86_64, ARM/Thumb/AArch64, MIPS, Xtensa/ESP32, RISC-V, OpenRISC 1000, PowerPC, 68k, SuperH, and SPARC).
- **Disassembly & Padding Collapse:** Slice and full-file disassembly via static Rizin `0.7.4`, Capstone, and custom decoders, with automatic `.fill` collapsing for repeated padding/blank runs.
- **Forensics & Unpacking:** String extraction, secret/key/EDID/media carving, and embedded firmware container/filesystem inspection.
