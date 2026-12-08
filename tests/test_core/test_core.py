import hashlib
import zipfile

import pytest

from backend.core.apk_validator import validate_apk
from backend.core.certificate_extractor import describe_certificate
from backend.core.dex_parser import (CallSite, ClassRecord, CodeIndex, MethodRecord, build_code_index,
                                     parse_signature, trace_method)
from backend.core.exceptions import ConfigurationError, InvalidAPKError, ScannerError
from backend.core.hash_calculator import calculate_hashes
from backend.core.manifest_parser import parse_manifest
from backend.core.rule_loader import load_rules
from backend.core.scan_context import ScanContext
from backend.core.string_extractor import StringCollector, extract_asset_strings
from backend.models.finding import evidence
from tests.conftest import manifest_xml, write_apk


def test_valid_multidex_and_native_listing(tmp_path, settings):
    path = write_apk(tmp_path / "a.apk", {"classes2.dex": b"x", "classes10.dex": b"x", "lib/x86/libz.so": b"x"})
    summary = validate_apk(path, settings)
    assert summary.dex_files == ["classes.dex", "classes10.dex", "classes2.dex"]
    assert summary.native_libraries == ["lib/x86/libz.so"]


def test_apk_without_dex_is_valid_with_warning(tmp_path, settings):
    assert validate_apk(write_apk(tmp_path / "a.apk", dex=False), settings).warnings


@pytest.mark.parametrize("content", [b"", b"not a zip", b"PK\x03\x04garbage"])
def test_rejects_non_archives(tmp_path, settings, content):
    path = tmp_path / "a.apk"
    path.write_bytes(content)
    with pytest.raises(InvalidAPKError):
        validate_apk(path, settings)


@pytest.mark.parametrize("name", ["../evil", "/abs", "a/../../b", "C:/x"])
def test_rejects_traversal(tmp_path, settings, name):
    with pytest.raises(InvalidAPKError, match="Unsafe"):
        validate_apk(write_apk(tmp_path / "a.apk", {name: b"x"}), settings)


def test_rejects_symlink(tmp_path, settings):
    path = write_apk(tmp_path / "a.apk")
    info = zipfile.ZipInfo("link")
    info.external_attr = 0o120777 << 16
    with zipfile.ZipFile(path, "a") as archive:
        archive.writestr(info, "/etc/passwd")
    with pytest.raises(InvalidAPKError, match="symbolic"):
        validate_apk(path, settings)


def test_missing_manifest(tmp_path, settings):
    path = tmp_path / "a.apk"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("classes.dex", b"x")
    with pytest.raises(InvalidAPKError, match="AndroidManifest"):
        validate_apk(path, settings)


@pytest.mark.parametrize("limits", [{"max_apk_size": 10}, {"max_entry_count": 1},
                                    {"max_uncompressed_size": 5}, {"max_entry_size": 5}])
def test_limits(tmp_path, settings, limits):
    with pytest.raises(InvalidAPKError):
        validate_apk(write_apk(tmp_path / "a.apk"), settings.with_overrides(**limits))


def test_zip_bomb_ratio(tmp_path, settings):
    path = write_apk(tmp_path / "a.apk")
    with zipfile.ZipFile(path, "a", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("bomb", b"\0" * (20 * 1024 * 1024))
    with pytest.raises(InvalidAPKError, match="ratio"):
        validate_apk(path, settings)


def test_corrupted_entry_data(tmp_path, settings):
    path = write_apk(tmp_path / "a.apk", {"assets/a.txt": b"A" * 100})
    data = bytearray(path.read_bytes())
    data[data.index(b"A" * 100) + 5] = ord("B")  # CRC mismatch
    path.write_bytes(bytes(data))
    with pytest.raises(InvalidAPKError):
        validate_apk(path, settings)


def test_hashes(tmp_path):
    path = tmp_path / "f"
    path.write_bytes(b"abc" * 100_000)
    hashes = calculate_hashes(path, chunk_size=7)
    assert hashes.sha256 == hashlib.sha256(path.read_bytes()).hexdigest()
    assert (len(hashes.sha1), len(hashes.md5)) == (40, 32)


def test_manifest_defaults_depend_on_sdk():
    body = ('<activity android:name=".A"><intent-filter><action android:name="x"/></intent-filter></activity>'
            '<provider android:name="P"/>')
    old = parse_manifest(manifest_xml(body, target=16, minimum=14))
    assert old.cleartext_traffic and old.allow_backup and not old.debuggable
    assert {c.name: c.exported for c in old.components} == {"com.example.app.A": True, "com.example.app.P": True}
    new = parse_manifest(manifest_xml(body, target=33))
    assert not new.cleartext_traffic
    assert [c.exported for c in new.components] == [True, False]


def test_manifest_explicit_values_and_protection_level():
    info = parse_manifest(manifest_xml(
        '<service android:name="S" android:exported="false"><intent-filter/></service>',
        'android:debuggable="0xffffffff" android:allowBackup="false" android:usesCleartextTraffic="true"',
        top='<permission android:name="p.X" android:protectionLevel="0x2"/>'))
    assert info.debuggable and not info.allow_backup and info.cleartext_traffic
    assert not info.components[0].exported
    assert info.declared_permissions == {"p.X": "signature"}


class FakeInstruction:
    """Mimics the Androguard 4.1.4 Instruction methods used by dex_parser."""

    def __init__(self, name, operands, literals=()):
        self.name, self.operands, self.literals = name, operands, list(literals)

    def get_name(self):
        return self.name

    def get_operands(self):
        return self.operands

    def get_literals(self):
        return self.literals

    def get_length(self):
        return 4


SIGNATURE = "Ljavax/crypto/Cipher;->getInstance(Ljava/lang/String;)Ljavax/crypto/Cipher;"
INSTRUCTIONS = [
    FakeInstruction("const-string", [(0, 0), (257, 1, "DES")]),
    FakeInstruction("invoke-static", [(0, 0), (256, 2, SIGNATURE)]),
    FakeInstruction("move-result-object", [(0, 0)]),
    FakeInstruction("invoke-static", [(0, 0), (256, 2, SIGNATURE)]),
]


def test_register_trace_recovers_and_invalidates_constants():
    invocations, opcodes, constants = trace_method(INSTRUCTIONS)
    assert [i[2] for i in invocations] == [["DES"], [None]]
    assert invocations[1][0] == 12 and constants == ["DES"] and len(opcodes) == 4


def test_instruction_without_operands_does_not_crash():
    invocations, opcodes, _ = trace_method([FakeInstruction("invoke-polymorphic", None)] + INSTRUCTIONS)
    assert len(invocations) == 2 and opcodes[0] == "invoke-polymorphic"


def test_code_index_from_fake_analysis():
    class Method:
        def get_instructions(self):
            return iter(INSTRUCTIONS)

        def get_name(self):
            return "run"

        def get_descriptor(self):
            return "()V"

    class MethodAnalysis:
        def is_external(self):
            return False

        def get_method(self):
            return Method()

    class ClassAnalysis:
        name, extends, implements = "Lcom/example/Main;", "Ljava/lang/Object;", []

        def get_methods(self):
            return [MethodAnalysis()]

    class Analysis:
        def get_internal_classes(self):
            return [ClassAnalysis()]

    index = build_code_index(Analysis())
    found = index.match("javax.crypto.Cipher->getInstance")
    assert found[0].caller_class == "com.example.Main" and found[0].args == ("DES",)
    assert parse_signature("[Lx/Y;->clone()Lj;")[:2] == ("x.Y", "clone")


def test_inherited_framework_calls_are_matched():
    classes = [ClassRecord("a.Base", "android.app.Activity"), ClassRecord("a.Main", "a.Base"),
               ClassRecord("a.Own", "android.app.Activity",
                           methods=[MethodRecord("a.Own", "getSharedPreferences")])]
    calls = [CallSite("a.Main", "x", "a.Main", "getSharedPreferences"),
             CallSite("a.Own", "x", "a.Own", "getSharedPreferences")]
    found = CodeIndex(calls, classes).match("android.content.Context->getSharedPreferences")
    assert found == calls[:1]


def test_asset_strings_keep_location_and_limits(tmp_path, settings):
    path = write_apk(tmp_path / "a.apk", {"assets/c.json": "one\ntwo\n"})
    collector = StringCollector(settings.with_overrides(max_strings=1))
    extract_asset_strings(path, collector, settings)
    assert collector.items[0].location == "assets/c.json:1" and collector.truncated


def test_certificate_description():
    from datetime import datetime, timedelta, timezone

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Android Debug")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1234).not_valid_before(now).not_valid_after(now + timedelta(days=1))
            .sign(key, hashes.SHA256()))
    info = describe_certificate(cert.public_bytes(serialization.Encoding.DER))
    assert (info.key_algorithm, info.key_size, info.signature_hash, info.self_signed) == ("RSA", 2048, "sha256", True)
    assert info.subject == "CN=Android Debug"


def test_context_caches_failures(tmp_path, settings, monkeypatch):
    attempts = []

    def broken(_path):
        attempts.append(1)
        raise ScannerError("nope")

    monkeypatch.setattr("backend.core.scan_context.load_apk", broken)
    context = ScanContext(write_apk(tmp_path / "a.apk"), settings)
    for _ in range(3):
        with pytest.raises(ScannerError):
            context.apk
    assert len(attempts) == 1


def test_evidence_redacts_credentials():
    text = evidence("url", "http://bob:hunter2@h/ AKIAABCDEFGHIJKLMNOP")["value"]
    assert "hunter2" not in text and "ABCDEFGHIJKLMNOP" not in text


@pytest.mark.parametrize("content", ["{", "[]", '{"version":"1","rules":[{"id":"a"}]}'])
def test_invalid_rule_files(tmp_path, content):
    path = tmp_path / "r.json"
    path.write_text(content)
    with pytest.raises(ConfigurationError):
        load_rules(path)


def test_duplicate_rule_ids(tmp_path):
    import json

    rule = dict(id="a", title="t", description="d", severity="Low", confidence="Low",
                evidence_required="e", references=[])
    path = tmp_path / "r.json"
    path.write_text(json.dumps({"version": "1", "rules": [rule, rule]}))
    with pytest.raises(ConfigurationError, match="duplicate"):
        load_rules(path)


def test_every_shipped_rule_file_loads(settings):
    root = settings.rules_dir
    load_rules(root / "malware/suspicious_apis.json", ("key",))
    load_rules(root / "malware/malware_patterns.json", ("all", "group"))
    load_rules(root / "malware/suspicious_permissions.json", ("permissions",))
