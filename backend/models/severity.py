"""Severity, confidence and status vocabularies shared by every module."""
from enum import Enum


class Severity(str, Enum):
    INFORMATIONAL = "Informational"
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"
    CRITICAL = "Critical"

    @property
    def rank(self) -> int:
        return list(Severity).index(self)


class Confidence(str, Enum):
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"

    @property
    def rank(self) -> int:
        return list(Confidence).index(self)


class VerificationStatus(str, Enum):
    OBSERVED = "Observed"          # seen at runtime, or a directly verifiable fact in the file
    INFERRED = "Inferred"          # derived from static evidence
    UNVERIFIED = "Needs manual verification"


class RiskClassification(str, Enum):
    LOW = "Low Risk"
    SUSPICIOUS = "Suspicious"
    HIGH = "High Risk"
    INCONCLUSIVE = "Inconclusive"
