# Test fixtures

Tests generate their fixtures at runtime (see `tests/conftest.py`). No APKs or
malware are shipped. Put your own legally obtained APKs outside the repository
and point `APKSCAN_TEST_APK` at one to run the real-APK integration tests.
