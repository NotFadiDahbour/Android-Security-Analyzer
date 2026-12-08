"""Metadata, symbols and strings of embedded ELF libraries (requires pyelftools).

This is NOT disassembly: nothing here shows what native code does at runtime.
"""
from __future__ import annotations

import io
import re
from dataclasses import dataclass, field

from backend.core.exceptions import MissingDependencyError

MAX_LIBRARIES = 60
MAX_STRINGS = 20_000
_PRINTABLE = re.compile(rb"[\x20-\x7e]{6,300}")


@dataclass
class NativeLibrary:
    path: str
    architecture: str = ""
    imports: set[str] = field(default_factory=set)
    exports: set[str] = field(default_factory=set)
    needed: list[str] = field(default_factory=list)
    strings: list[str] = field(default_factory=list)
    executable_stack: bool | None = None  # None: no PT_GNU_STACK header
    relro: str = "none"  # none | partial | full
    pie: bool = False
    stack_canary: bool = False
    text_relocations: bool = False
    rpath: str = ""
    error: str = ""


def parse_elf(path: str, data: bytes) -> NativeLibrary:
    try:
        from elftools.elf.dynamic import DynamicSection
        from elftools.elf.elffile import ELFFile
        from elftools.elf.sections import SymbolTableSection
    except ImportError as exc:
        raise MissingDependencyError("pyelftools is not installed") from exc
    library = NativeLibrary(path)
    try:
        elf = ELFFile(io.BytesIO(data))
        library.architecture = elf.get_machine_arch()
        library.pie = elf["e_type"] == "ET_DYN"
        bind_now = False
        for segment in elf.iter_segments():
            if segment["p_type"] == "PT_GNU_STACK":
                library.executable_stack = bool(segment["p_flags"] & 0x1)  # PF_X
            elif segment["p_type"] == "PT_GNU_RELRO":
                library.relro = "partial"
        for section in elf.iter_sections():
            if isinstance(section, DynamicSection):
                for tag in section.iter_tags():
                    kind = tag.entry.d_tag
                    if kind == "DT_NEEDED":
                        library.needed.append(tag.needed)
                    elif kind == "DT_BIND_NOW":
                        bind_now = True
                    elif kind == "DT_FLAGS":
                        bind_now |= bool(tag.entry.d_val & 0x8)  # DF_BIND_NOW
                        library.text_relocations |= bool(tag.entry.d_val & 0x4)  # DF_TEXTREL
                    elif kind == "DT_FLAGS_1":
                        bind_now |= bool(tag.entry.d_val & 0x1)  # DF_1_NOW
                    elif kind == "DT_TEXTREL":
                        library.text_relocations = True
                    elif kind in ("DT_RPATH", "DT_RUNPATH"):
                        library.rpath = getattr(tag, "rpath", getattr(tag, "runpath", ""))
            elif isinstance(section, SymbolTableSection) and section.name == ".dynsym":
                for symbol in section.iter_symbols():
                    if not symbol.name:
                        continue
                    if symbol["st_shndx"] == "SHN_UNDEF":
                        library.imports.add(symbol.name)
                    else:
                        library.exports.add(symbol.name)
        if library.relro == "partial" and bind_now:
            library.relro = "full"
        library.stack_canary = bool({"__stack_chk_fail", "__stack_chk_guard"}
                                    & (library.imports | library.exports))
        for number, match in enumerate(_PRINTABLE.finditer(data)):
            if number >= MAX_STRINGS:
                break
            library.strings.append(match.group().decode("ascii"))
    except Exception as exc:  # malformed ELF
        library.error = f"{type(exc).__name__}: {exc}"[:200]
    return library
