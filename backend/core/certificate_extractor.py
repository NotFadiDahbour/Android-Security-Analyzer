"""Describe signing certificates and, separately, verify the signature.

Extraction only reads certificates; it proves nothing about integrity.
Verification requires Android's ``apksigner`` tool.
"""
from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field
from pathlib import Path

from backend.core.exceptions import ScannerError
from backend.utils.command_runner import find_tool, run_command


@dataclass
class CertificateInfo:
    subject: str
    issuer: str
    serial_number: str
    not_before: str
    not_after: str
    sha256: str
    sha1: str
    key_algorithm: str
    key_size: int
    signature_hash: str
    self_signed: bool

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class SigningInfo:
    certificates: list[CertificateInfo] = field(default_factory=list)
    schemes: list[str] = field(default_factory=list)
    verification: str = "not_performed"  # verified | failed | not_performed
    verification_detail: str = ""
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def describe_certificate(der: bytes) -> CertificateInfo:
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import dsa, ec, rsa

    cert = x509.load_der_x509_certificate(der)
    key = cert.public_key()
    key_types = ((rsa.RSAPublicKey, "RSA"), (dsa.DSAPublicKey, "DSA"), (ec.EllipticCurvePublicKey, "EC"))
    algorithm = next((name for cls, name in key_types if isinstance(key, cls)), type(key).__name__)
    try:
        signature_hash = cert.signature_hash_algorithm.name
    except Exception:  # unsupported or hashless algorithms
        signature_hash = "unknown"
    return CertificateInfo(
        subject=cert.subject.rfc4514_string(),
        issuer=cert.issuer.rfc4514_string(),
        serial_number=format(cert.serial_number, "x"),
        not_before=cert.not_valid_before_utc.isoformat(),
        not_after=cert.not_valid_after_utc.isoformat(),
        sha256=hashlib.sha256(der).hexdigest(),
        sha1=hashlib.sha1(der, usedforsecurity=False).hexdigest(),
        key_algorithm=algorithm,
        key_size=getattr(key, "key_size", 0),
        signature_hash=signature_hash,
        self_signed=cert.subject == cert.issuer,
    )


def verify_signature(apk_path: Path, min_sdk: int | None = None) -> tuple[str, str]:
    """Run ``apksigner verify``; return ``(state, detail)``."""
    tool = find_tool("apksigner")
    if not tool:
        return "not_performed", "apksigner (Android build-tools) is not on PATH"
    args = [tool, "verify", "--verbose"]
    if min_sdk:
        args += ["--min-sdk-version", str(min_sdk)]
    try:
        result = run_command(args + [str(Path(apk_path).resolve())], timeout=60)
    except ScannerError as exc:
        return "not_performed", str(exc)
    state = "verified" if result.ok else "failed"
    return state, (result.stdout + result.stderr).strip()[:1500]


def extract_signing_info(apk, apk_path: Path, min_sdk: int | None = None) -> SigningInfo:
    """Collect certificates from v1/v2/v3 blocks of an Androguard ``APK``."""
    info = SigningInfo()
    der_certificates: list[bytes] = []

    def attempt(label: str, action):
        try:
            return action()
        except Exception as exc:
            info.errors.append(f"{label}: {type(exc).__name__}: {exc}"[:200])
            return None

    for scheme, present, getter in (("v2", "is_signed_v2", "get_certificates_der_v2"),
                                    ("v3", "is_signed_v3", "get_certificates_der_v3"),
                                    ("v3.1", "is_signed_v31", "get_certificates_der_v31")):
        if attempt(scheme, getattr(apk, present)):
            info.schemes.append(scheme)
            der_certificates += attempt(scheme, getattr(apk, getter)) or []
    if attempt("v1", apk.is_signed_v1):
        info.schemes.insert(0, "v1")
        for name in attempt("v1", apk.get_signature_names) or []:
            der = attempt("v1", lambda n=name: apk.get_certificate_der(n))
            if der:
                der_certificates.append(der)
    for der in dict.fromkeys(der_certificates):
        described = attempt("certificate", lambda d=der: describe_certificate(d))
        if described:
            info.certificates.append(described)
    info.verification, info.verification_detail = verify_signature(apk_path, min_sdk)
    return info
