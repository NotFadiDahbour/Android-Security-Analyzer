"""DEX static cryptography checks (M10)."""
from __future__ import annotations

from backend.core.rule_loader import load_rules
from backend.models.severity import Confidence, Severity
from backend.vuln_scanner.base import AnalyzerOutput, CheckOutcome, build_finding, require_dex_code
from backend.vuln_scanner.redaction import redact_secret_literal, vuln_evidence
from backend.vuln_scanner.schema import CheckStatus

ANALYZER_NAME = "vuln_crypto"
OWNED_CHECKS = (
    "VULN-M10-WEAK-CIPHER",
    "VULN-M10-WEAK-HASH",
    "VULN-M10-WEAK-PRNG",
    "VULN-M10-HARDCODED-CRYPTO-MATERIAL",
)

_ECB_OR_BARE_AES = {"AES"}
_BROKEN_CIPHERS = {"DES", "DESEDE", "3DES", "RC2", "RC4", "ARCFOUR", "BLOWFISH"}
_WEAK_HASHES = {"MD2", "MD4", "MD5", "SHA-1", "SHA1", "HMACMD5", "HMACSHA1", "PBEWITHMD5ANDDES"}
_SECURITY_CONTEXT_HINTS = ("crypto", "cipher", "token", "auth", "key", "otp", "pin", "session", "secret", "password", "nonce")


def _first_str_arg(args: tuple) -> str | None:
    for arg in args:
        if isinstance(arg, str) and arg.strip():
            return arg.strip()
    return None


def _has_constant_arg(args: tuple) -> object | None:
    for arg in args:
        if arg is not None:
            return arg
    return None


def _check_ciphers(code, rules_map: dict, categories_map: dict, crypto_rules: dict) -> tuple[list, CheckOutcome]:
    rule = rules_map["VULN-M10-WEAK-CIPHER"]
    ecb_rule = crypto_rules["VULN-M10-WEAK-CIPHER-ECB"]
    broken_rule = crypto_rules["VULN-M10-WEAK-CIPHER-BROKEN"]
    cat_name = categories_map[rule["owasp_category"]]

    findings = []
    unknown_calls = []
    for call in code.match("javax.crypto.Cipher->getInstance", app_only=True):
        transform = _first_str_arg(call.args)
        if not transform:
            unknown_calls.append(vuln_evidence("api_call", "Cipher.getInstance(<dynamic>)", call.location))
            continue
        upper = transform.upper()
        parts = upper.split("/")
        algo = parts[0]
        mode = parts[1] if len(parts) > 1 else ""
        if algo in _BROKEN_CIPHERS or upper == "RSA/NONE/NOPADDING":
            findings.append(build_finding(
                rule,
                rule_name=broken_rule["id"],
                title=broken_rule["title"],
                severity=broken_rule["severity"],
                confidence=broken_rule["confidence"],
                description=f"Cipher.getInstance(\"{transform}\") uses a broken or deprecated algorithm/padding.",
                evidence=[vuln_evidence("cipher_transformation", f"Cipher.getInstance(\"{transform}\")", call.location)],
                location=call.location,
                suggested_fix=broken_rule["suggested_fix"],
                references=broken_rule["references"],
                analyzer=ANALYZER_NAME,
                owasp_category_name=cat_name,
            ))
        elif mode == "ECB" or upper in _ECB_OR_BARE_AES:
            findings.append(build_finding(
                rule,
                rule_name=ecb_rule["id"],
                title=ecb_rule["title"],
                severity=ecb_rule["severity"],
                confidence=ecb_rule["confidence"],
                description=f"Cipher.getInstance(\"{transform}\") uses ECB mode (bare 'AES' defaults to AES/ECB/PKCS5Padding on Android).",
                evidence=[vuln_evidence("cipher_transformation", f"Cipher.getInstance(\"{transform}\")", call.location)],
                location=call.location,
                suggested_fix=ecb_rule["suggested_fix"],
                references=ecb_rule["references"],
                analyzer=ANALYZER_NAME,
                owasp_category_name=cat_name,
            ))

    if findings:
        return findings, CheckOutcome(CheckStatus.FINDING, f"Detected {len(findings)} weak cipher or ECB mode call(s).", location=findings[0].location)
    if unknown_calls:
        return [], CheckOutcome(
            CheckStatus.NEEDS_REVIEW,
            "Cipher.getInstance() called with a non-constant transformation string; verify mode manually.",
            evidence=unknown_calls[:10],
            location=unknown_calls[0]["location"],
        )
    return [], CheckOutcome(CheckStatus.PASSED, "No ECB mode or broken Cipher.getInstance() algorithms found.")


def _check_hashes(code, rules_map: dict, categories_map: dict, crypto_rules: dict) -> tuple[list, CheckOutcome]:
    rule = rules_map["VULN-M10-WEAK-HASH"]
    hash_rule = crypto_rules["VULN-M10-WEAK-HASH"]
    cat_name = categories_map[rule["owasp_category"]]

    findings = []
    calls = (
        code.match("java.security.MessageDigest->getInstance", app_only=True)
        + code.match("javax.crypto.Mac->getInstance", app_only=True)
        + code.match("javax.crypto.SecretKeyFactory->getInstance", app_only=True)
    )
    for call in calls:
        algo = _first_str_arg(call.args)
        if algo and algo.upper() in _WEAK_HASHES:
            findings.append(build_finding(
                rule,
                severity=hash_rule["severity"],
                confidence=hash_rule["confidence"],
                description=f"{call.target}(\"{algo}\") uses a cryptographically weak hash/MAC algorithm.",
                evidence=[vuln_evidence("weak_hash", f"{call.target}(\"{algo}\")", call.location)],
                location=call.location,
                analyzer=ANALYZER_NAME,
                owasp_category_name=cat_name,
            ))

    if findings:
        return findings, CheckOutcome(CheckStatus.FINDING, f"Detected {len(findings)} weak hash/MAC algorithm call(s).", location=findings[0].location)
    return [], CheckOutcome(CheckStatus.PASSED, "No MD2/MD4/MD5/SHA-1 cryptographic digest or MAC calls found.")


def _check_prng(code, rules_map: dict, categories_map: dict) -> tuple[list, CheckOutcome]:
    rule = rules_map["VULN-M10-WEAK-PRNG"]
    cat_name = categories_map[rule["owasp_category"]]
    findings = []

    for call in code.match("java.security.SecureRandom->setSeed", app_only=True):
        seed_val = _has_constant_arg(call.args[1:] if len(call.args) > 1 else call.args)
        if seed_val is not None:
            findings.append(build_finding(
                rule,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                description="SecureRandom.setSeed() is called with a static constant seed, making PRNG output predictable.",
                evidence=[vuln_evidence("static_prng_seed", f"SecureRandom.setSeed({redact_secret_literal(str(seed_val), 'seed')})", call.location)],
                location=call.location,
                analyzer=ANALYZER_NAME,
                owasp_category_name=cat_name,
            ))

    for call in code.match("java.util.Random->*", app_only=True):
        if call.target_method not in ("<init>", "nextBytes", "nextInt", "nextLong", "nextDouble", "nextFloat"):
            continue
        loc_lower = f"{call.caller_class}.{call.caller_method}".lower()
        is_sec_context = any(hint in loc_lower for hint in _SECURITY_CONTEXT_HINTS)
        findings.append(build_finding(
            rule,
            severity=Severity.MEDIUM if is_sec_context else Severity.LOW,
            confidence=Confidence.MEDIUM,
            description="java.util.Random is a non-cryptographic PRNG and must not be used for security-sensitive randomness.",
            evidence=[vuln_evidence("weak_prng", call.target, call.location)],
            location=call.location,
            analyzer=ANALYZER_NAME,
            owasp_category_name=cat_name,
        ))

    if findings:
        return findings, CheckOutcome(CheckStatus.FINDING, f"Detected {len(findings)} weak PRNG call(s).", location=findings[0].location)
    return [], CheckOutcome(CheckStatus.PASSED, "No java.util.Random or static SecureRandom.setSeed() usage found.")


def _find_method_record(code, class_name: str, method_name: str):
    for cls in code.classes:
        if cls.name == class_name:
            for m in cls.methods:
                if m.name == method_name:
                    return m
    return None


def _check_hardcoded_material(code, rules_map: dict, categories_map: dict) -> tuple[list, CheckOutcome]:
    rule = rules_map["VULN-M10-HARDCODED-CRYPTO-MATERIAL"]
    cat_name = categories_map[rule["owasp_category"]]
    findings = []

    targets = (
        ("IvParameterSpec", "hardcoded IV", code.match("javax.crypto.spec.IvParameterSpec-><init>", app_only=True)),
        ("SecretKeySpec", "hardcoded key", code.match("javax.crypto.spec.SecretKeySpec-><init>", app_only=True)),
    )
    for kind, label, calls in targets:
        for call in calls:
            # Direct constant in call args (ignoring algorithm arg on SecretKeySpec when possible)
            direct_consts = [a for a in call.args if isinstance(a, str) and a]
            # For SecretKeySpec(byte[], String algorithm), the algorithm string ("AES") is NOT the key!
            if kind == "SecretKeySpec" and len(call.args) >= 2 and isinstance(call.args[-1], str) and len(direct_consts) == 1:
                if call.args[-1].upper() in {"AES", "DES", "DESEDE", "HMACSHA256", "HMACSHA1", "RC4", "BLOWFISH"}:
                    direct_consts = []

            if direct_consts:
                redacted = redact_secret_literal(direct_consts[0], label)
                findings.append(build_finding(
                    rule,
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    description=f"{kind} is initialized with a constant/hardcoded value ({redacted}).",
                    evidence=[vuln_evidence("hardcoded_crypto", f"{kind}({redacted})", call.location)],
                    location=call.location,
                    analyzer=ANALYZER_NAME,
                    owasp_category_name=cat_name,
                ))
                continue

            # Look for preceding String.getBytes() on a constant receiver string (args[0]) in the same method
            sibling_calls = [
                c for c in code.calls_from_class(call.caller_class)
                if c.caller_method == call.caller_method
                and c.target == "java.lang.String.getBytes"
                and (call.offset == 0 or c.offset <= call.offset)
                and c.args
                and isinstance(c.args[0], str)
                and c.args[0]
            ]
            if sibling_calls:
                literal = sibling_calls[-1].args[0]
                redacted = redact_secret_literal(literal, label)
                findings.append(build_finding(
                    rule,
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    description=f"{kind} receives bytes from a hardcoded string literal ({redacted}).",
                    evidence=[vuln_evidence("hardcoded_crypto", f"{kind} via String.getBytes({redacted})", call.location)],
                    location=call.location,
                    analyzer=ANALYZER_NAME,
                    owasp_category_name=cat_name,
                ))
                continue

            # Look for fill-array-data in the enclosing method opcodes
            method_rec = _find_method_record(code, call.caller_class, call.caller_method)
            if method_rec and any(op == "fill-array-data" for op in method_rec.opcodes):
                findings.append(build_finding(
                    rule,
                    severity=Severity.HIGH,
                    confidence=Confidence.MEDIUM,
                    description=f"{kind} is initialized in a method using static array data (fill-array-data).",
                    evidence=[vuln_evidence("hardcoded_crypto", f"{kind} with static byte array [redacted]", call.location)],
                    location=call.location,
                    analyzer=ANALYZER_NAME,
                    owasp_category_name=cat_name,
                ))

    if findings:
        return findings, CheckOutcome(CheckStatus.FINDING, f"Detected {len(findings)} hardcoded key/IV usage(s).", location=findings[0].location)
    return [], CheckOutcome(CheckStatus.PASSED, "No hardcoded SecretKeySpec keys or static IvParameterSpec IVs detected.")


def analyze(context, rules_map: dict, categories_map: dict) -> AnalyzerOutput:
    """Run static DEX cryptography checks."""
    output = AnalyzerOutput()
    code, reason = require_dex_code(context)
    if code is None:
        for check_id in OWNED_CHECKS:
            output.outcomes[check_id] = CheckOutcome(CheckStatus.NOT_ASSESSED, reason)
        return output

    crypto_rules = {
        r["id"]: r
        for r in load_rules(context.settings.rules_dir / "vuln" / "crypto_rules.json", ("owasp_category", "mastg_test_id", "suggested_fix", "algorithms"))
    }
    for check_id, handler in (
        ("VULN-M10-WEAK-CIPHER", lambda: _check_ciphers(code, rules_map, categories_map, crypto_rules)),
        ("VULN-M10-WEAK-HASH", lambda: _check_hashes(code, rules_map, categories_map, crypto_rules)),
        ("VULN-M10-WEAK-PRNG", lambda: _check_prng(code, rules_map, categories_map)),
        ("VULN-M10-HARDCODED-CRYPTO-MATERIAL", lambda: _check_hardcoded_material(code, rules_map, categories_map)),
    ):
        found, outcome = handler()
        output.findings.extend(found)
        output.outcomes[check_id] = outcome
    return output
