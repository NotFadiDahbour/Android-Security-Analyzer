"""Streaming file hashes. SHA-256 is the identifier; SHA-1/MD5 are for lookups only."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class FileHashes:
    sha256: str
    sha1: str
    md5: str


def calculate_hashes(path: Path, chunk_size: int = 1024 * 1024) -> FileHashes:
    sha256 = hashlib.sha256()
    sha1 = hashlib.sha1(usedforsecurity=False)
    md5 = hashlib.md5(usedforsecurity=False)
    with Path(path).open("rb") as stream:
        while chunk := stream.read(chunk_size):
            for digest in (sha256, sha1, md5):
                digest.update(chunk)
    return FileHashes(sha256.hexdigest(), sha1.hexdigest(), md5.hexdigest())
