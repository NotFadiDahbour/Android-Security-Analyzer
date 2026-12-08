"""Project-specific exceptions."""


class ScannerError(Exception):
    """Base class for all expected scanner errors."""


class InvalidAPKError(ScannerError):
    """The input is not an acceptable APK."""


class APKParsingError(ScannerError):
    """Androguard could not parse the APK."""


class AnalysisError(ScannerError):
    """An analyzer could not finish."""


class MissingDependencyError(ScannerError):
    """A required library or external tool is unavailable."""


class ConfigurationError(ScannerError):
    """Configuration or rule files are invalid."""


class ExternalCommandError(ScannerError):
    """An external command failed."""


class AnalysisTimeoutError(ScannerError):
    """An operation exceeded its time limit."""
