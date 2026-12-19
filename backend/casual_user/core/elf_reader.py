"""Read the architecture, imported functions and printable text of native libraries."""
import io
import re
from dataclasses import dataclass, field
from itertools import islice

from backend.core.exceptions import MissingDependencyError

MAX_LIBRARIES = 60
MAX_STRINGS = 20_000
_PRINTABLE = re.compile(rb"[\x20-\x7e]{6,300}")


@dataclass
class NativeLibrary:
    path: str
    architecture: str = ""
    imports: set[str] = field(default_factory=set)
    strings: list[str] = field(default_factory=list)
    error: str = ""


def parse_elf(path: str, data: bytes) -> NativeLibrary:
    try:
        from elftools.elf.elffile import ELFFile
        from elftools.elf.sections import SymbolTableSection
    except ImportError as exc:
        raise MissingDependencyError("pyelftools is not installed") from exc

    library = NativeLibrary(path)
    try:
        elf = ELFFile(io.BytesIO(data))
        library.architecture = elf.get_machine_arch()
        for section in elf.iter_sections():
            if not isinstance(section, SymbolTableSection) or section.name != ".dynsym":
                continue
            for symbol in section.iter_symbols():
                # Undefined symbols are supplied by another library.
                if symbol.name and symbol["st_shndx"] == "SHN_UNDEF":
                    library.imports.add(symbol.name)

        for match in islice(_PRINTABLE.finditer(data), MAX_STRINGS):
            library.strings.append(match.group().decode("ascii"))
    except Exception as exc:  # malformed ELF
        library.error = f"{type(exc).__name__}: {exc}"[:200]
    return library
