# Linux setup and operation

This is the setup guide for both static scanning and dynamic scanning. Run
commands from the project folder as your normal user. Only system package
installation and group membership changes need `sudo`.

## 1. Python and project installation

The source targets Python **3.10–3.14**. For the pinned submission environment,
use **Python 3.14**; the recorded environment uses **3.14.4 on Ubuntu x86_64**.
See [the environment baseline](environment-baseline.md) for provenance and limits.

On Ubuntu, install the prerequisites:

```bash
sudo apt-get update
sudo apt-get install -y python3 python3-venv python3-pip python3-dev build-essential git xz-utils
python3 --version
```

If your distribution supplies a different Python version, install Python 3.14
and its venv/development packages through your distribution's supported method
before using the pinned setup. Do not replace the system Python manually.

```bash
git clone https://github.com/NotFadiDahbour/Android-Security-Analyzer.git
cd Android-Security-Analyzer
./run.sh setup-locked
```

`setup-locked` creates `.venv` with Python 3.14 and installs
`requirements-linux-py314.lock`, including APKPilot from the exact recorded Git
commit. It checks package consistency and the scanner rules. It needs GitHub and
PyPI access; no neighboring APKPilot checkout is assumed. An existing `.venv`
using another Python version is rejected. Use a fresh checkout for the pinned
setup instead of deleting a working environment.

For an existing explicit APKPilot checkout, the alternative is:

```bash
./run.sh setup
APKPILOT_DIR=/absolute/path/to/APKPilot
.venv/bin/python -m pip install -e "$APKPILOT_DIR"
.venv/bin/python -m pip install -r requirements-dynamic.txt
.venv/bin/python -m pip check
git -C "$APKPILOT_DIR" rev-parse HEAD
```

Replace the placeholder with your actual path, for example
`"$HOME/Projects/APKPilot"`. This flexible installation is not the pinned
snapshot. Compare its revision with the baseline. For static-only use,
`./run.sh setup` is enough. If YARA must compile and installation fails, install
`libyara-dev` and retry.

Optional local settings:

```bash
cp .env.example .env
```

Edit `.env` only if needed. It is ignored by Git and loaded by the launchers.
The example contains no credentials. Do not overwrite an existing `.env` when
updating the project.

## 2. Android SDK and emulator

Install [Android Studio](https://developer.android.com/studio) and use SDK Manager
to install **Android SDK Platform-Tools** (`adb`), **Android SDK Build-Tools**
(`aapt2`; baseline 36.0.0), **Android Emulator**, and a **Google APIs or AOSP system
image that supports `adb root`**. Google Play images do not support this setup's
root requirement. The saved successful run used Android 12 / API 31, Google APIs,
x86_64. Use an image compatible with your host CPU; the Frida server must match
the emulator CPU, not merely the host CPU.

In Device Manager, create an emulator with **any name**. Start exactly one and
wait for its home screen. Physical phones are not supported by this workflow.
See Android's [AVD guide](https://developer.android.com/studio/run/managing-avds).

The default SDK path is `$HOME/Android/Sdk`. For another location, set
`ANDROID_HOME` in `.env` or your terminal. For manual ADB commands below:

```bash
export ANDROID_HOME="$HOME/Android/Sdk"
export PATH="$ANDROID_HOME/platform-tools:$PATH"
```

These exports apply to the current terminal. Put them in your shell profile if
you want them available in future terminals. `ANDROID_SDK_ROOT` is also accepted
by the project when `ANDROID_HOME` is unset.

On Ubuntu hosts that need KVM permissions:

```bash
sudo apt-get install -y qemu-kvm
sudo usermod -aG kvm "$USER"
```

Log out and back in after a group change. Hardware virtualization must be enabled
in the host firmware; a Linux VM also needs nested virtualization support.

## 3. Install the matching Frida server once

With exactly one emulator running, inspect the required version and CPU:

```bash
.venv/bin/python -c 'import frida; print(frida.__version__)'
adb devices
adb shell getprop ro.product.cpu.abi
```

Download and extract the corresponding Android server from
[Frida releases](https://github.com/frida/frida/releases). For the pinned snapshot
and x86_64 emulator, use **frida-server-17.32.3-android-x86_64.xz**. The Frida
**client and server versions must match exactly** for this project's readiness
check; `frida-tools` has its own, different version number. Use `android-arm64`
for an `arm64-v8a` emulator, rather than the x86_64 binary.

For the baseline file (adjust the local filename for another version/CPU):

```bash
unxz frida-server-17.32.3-android-x86_64.xz
adb root
adb wait-for-device
adb push frida-server-17.32.3-android-x86_64 /data/local/tmp/frida-server
adb shell chmod 755 /data/local/tmp/frida-server
```

The project expects this exact device path. Replacing the file does not replace
an already running server process; restart the emulator after a version change.
See [Frida's Android setup](https://frida.re/docs/android/).

## 4. Start and check dynamic analysis

Every session: start one emulator, wait for its home screen, then run:

```bash
./start-scan.sh
./run.sh web
```

`start-scan.sh` runs bounded checks, targets the emulator by ADB serial, restarts
ADB as root, confirms root and completed boot, checks the Frida server version,
starts it if needed, and verifies a live Frida connection. It prints **Ready**
only when all checks pass. It does not create/start an emulator or install
missing packages automatically.

To diagnose without restarting ADB or starting Frida:

```bash
./run.sh doctor
```

To check just host dependencies before an emulator is available:

```bash
./run.sh doctor --host-only
```

The doctor checks Python, APKPilot, uiautomator2, YAML, Frida, the Java bridge,
package consistency, ADB, Build-Tools, emulator selection, boot, root, server
version, server process, and a live Frida connection. Failed checks return a
nonzero exit code and explain the next action. Host-only success does not mean
the emulator is ready. Tool checks may start the local ADB daemon.

Open **http://127.0.0.1:5000 → Vulnerability Scanner → Dynamic Analysis**.
The dashboard is local and single-user; leave it bound to localhost.

## 5. Test app backend and login credentials

Some test apps, including InsecureBankv2, need a separate backend. Start the
backend using that app's own instructions, create the intended test account,
and configure the app to reach it **before** scanning. The scanner does not
start or configure the app's backend. Check a manual login in the emulator if
APKPilot cannot log in.

For a backend running on the same computer, the standard Android Emulator
host-loopback alias is `10.0.2.2`; `127.0.0.1` inside the emulator refers to the
emulator itself. Configure the app with the backend's actual port, and check
container port mappings and firewall settings where applicable. See the
[AOSP emulator networking reference](https://android.git.googlesource.com/platform/frameworks/base/+/refs/heads/jb-dev/docs/html/tools/devices/emulator.jd).

On the upload page, enter the account under **Login credentials (optional)**:

- Enter both username and password, or leave both blank.
- APKPilot uses them for recognized login screens; Frida uses the same test
  password for exposure checks. Blank fields explicitly disable credentials for
  that web scan, even if terminal exports exist.
- Credentials apply to that scan and are not saved as dashboard settings.
  APKPilot artifacts can still show app UI; keep reports private.
- Exposure matching requires a password of at least four characters. Reports
  omit the matched log/request contents; username matches alone are not findings.

Keep the emulator visible for manual checkpoints. Default exploration limits
are 15 minutes, 100 actions, and depth 15. Only exercised behavior is observed;
unsupported libraries and encoded/streaming data may be missed.

The CLI remains available:

```bash
.venv/bin/python -m backend.dynamic_vuln_scanner.combined_scan /path/to/app.apk
```

CLI login uses `APKPILOT_TEST_USERNAME` and `APKPILOT_TEST_PASSWORD` exported in
the same terminal. Web users do not need those exports. Dynamic reports are
saved in `storage/dynamic_reports/`.

## 6. Static or malware scans

These do not require an emulator or Frida server:

```bash
./run.sh web
./run.sh scan /path/to/app.apk -o report.json
```

## 7. Clean source submission

`.gitignore` excludes virtual environments, local environment/credential files,
APKs, runtime storage, session keys, and local databases. Keep only placeholders
in `.env.example`. Local reports are retained on your machine; these exclusions
do not delete them or retroactively untrack files.

Before packaging, review `git status --short` and `git ls-files`. After reviewing
and committing the intended source changes, create an archive from that commit:

```bash
git archive --format=zip --prefix=Android-Security-Analyzer/ --output=../submission-source.zip HEAD
```

This includes committed source only. Do not zip the entire working folder,
which can include ignored secrets and runtime data. The source archive needs
internet access for dependencies and the documented APKPilot repository access.
The university report is a separate submission, not generated by this command.

## Troubleshooting

| Symptom | Action |
|---|---|
| Multiple emulators | Close all but the intended emulator, regardless of AVD names. |
| `adb root` fails | Use an AOSP/Google APIs image that allows root, not Google Play. |
| Frida version mismatch | Install the exact client-matching server, restart the emulator, rerun the launcher. |
| Missing APKPilot | Use `setup-locked` or install from an explicit absolute checkout path into this project's `.venv`. |
| Missing `aapt2` | Install Build-Tools and check `ANDROID_HOME`. |
| APKPilot permission error | Run as your normal user. Inspect ownership of its specific `/tmp/apkpilot-locks-*` directory; avoid deleting other users' locks. |
| Login fails | Verify the test account and backend reachability from the emulator; enter credentials on the upload page. |
| Frida launch timeout | Open the app once, accept compatibility/permission-review dialogs, then retry. |
| APK rejected for an old target SDK | Prefer the baseline API 31 emulator; newer images may reject old test APKs. |
