# Recorded Linux environment

Captured from the installed project environment on 1 January 2027. This records
what is installed, not a claim that a fresh machine has been tested. Earlier
successful emulator reports did not record Python package versions. The saved
InsecureBankv2 run used Android 12 / API 31 on an x86_64 emulator.

| Component | Recorded version |
|---|---|
| Host | Ubuntu 26.04 LTS, x86_64 |
| Python | 3.14.4 |
| Android Platform-Tools | 37.0.1-15733141 (ADB 1.0.41) |
| Android Build-Tools | 36.0.0 |
| Relevant installed emulator image | Android 12 / API 31, Google APIs, x86_64 |
| APKPilot | 0.1.0, commit `2165a55e407c4ea1806ee745bb1ecb13366a3439` |
| Frida client | 17.32.3 |
| frida-tools | 14.13.2 |
| Server observed on current emulator | 17.31.1 (mismatched; replace before using the new launcher) |
| Required matching frida-server | 17.32.3, Android x86_64 for this emulator |
| Androguard | 4.1.4 |
| Flask | 3.1.3 |
| uiautomator2 | 3.17.0 |
| PyYAML | 6.0.5 |
| yara-python | 4.5.4 |

Installed Python packages, excluding pytest and its test-only dependencies, are pinned in
[`requirements-linux-py314.lock`](../requirements-linux-py314.lock).
APKPilot is installed directly from its exact
[Git revision](https://github.com/NotFadiDahbour/ApkPilot/tree/2165a55e407c4ea1806ee745bb1ecb13366a3439),
without requiring a neighboring folder. Git access to that repository is needed;
ensure the examiner has access if it is private. The inspected local checkout
had one deleted documentation file (`apkpilot_Agent_Specification.txt`) and no
reported runtime source changes. The pinned install uses the committed version.

`pip check` and host readiness checks passed in this environment. A live device
check confirmed one rooted, booted x86_64 emulator and a running server, but
failed the version check: the server was 17.31.1 while the client was 17.32.3.
The matching 17.32.3 server still needs to be installed and the emulator restarted.
No fresh APK scan or clean-machine installation was performed during this update.

The lock is a version snapshot, not a
hash-verified package archive. It depends on continued access to those package
versions and the Git commit. Use Python 3.14 for this snapshot; the project's
broader Python 3.10–3.14 range does not mean this exact package set installs on
every Python version or CPU architecture. Emulator and SDK binaries are installed
separately. A Frida server version recorded as required above must still be
verified against the running device by `./run.sh doctor`.
