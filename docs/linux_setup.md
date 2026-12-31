# Running on Linux (Ubuntu)

All commands are run from the project folder unless noted. Run everything as a normal user, never with `sudo` (except the `apt-get` lines).

## 1. One-time setup

```bash
sudo apt-get update
sudo apt-get install -y python3 python3-venv python3-pip git build-essential python3-dev
git clone https://github.com/NotFadiDahbour/Android-Security-Analyzer.git
cd Android-Security-Analyzer
chmod +x run.sh
./run.sh setup
```

`./run.sh setup` creates `.venv`, installs `requirements-dev.txt` (including yara-python) and verifies the rules. If yara-python fails to install:

```bash
sudo apt-get install -y libyara-dev
./run.sh setup
```

## 2. Malware analysis and static vulnerability scanning

```bash
./run.sh web                                     # web UI at http://127.0.0.1:5000
./run.sh scan path/to/file.apk -o report.json    # command-line scan
./run.sh test                                    # run the test suite
```

## 3. Dynamic analysis (APKPilot + Frida): one-time setup

1. Install Android Studio and create an emulator named `Test_Emulator` with a **Google APIs** x86_64 system image (not "Google Play", which does not allow `adb root`). For good emulator performance, enable KVM:

   ```bash
   sudo apt-get install -y qemu-kvm
   sudo adduser $USER kvm
   ```

   Log out and back in afterwards.

2. Add `adb` to your `PATH`:

   ```bash
   echo 'export PATH="$PATH:$HOME/Android/Sdk/platform-tools"' >> ~/.bashrc
   source ~/.bashrc
   ```

3. Clone APKPilot next to this project (so `../ApkPilot` exists), then install the dynamic dependencies:

   ```bash
   source .venv/bin/activate
   pip install -e ../ApkPilot
   pip install -r requirements-dynamic.txt
   ```

4. Download the `frida-server` build for `android-x86_64` from the [Frida releases page](https://github.com/frida/frida/releases). Its version must match `frida --version` (17.x). Extract it, start the emulator, then push it once:

   ```bash
   adb root
   adb push frida-server /data/local/tmp/frida-server
   adb shell chmod 755 /data/local/tmp/frida-server
   ```

## 4. Dynamic analysis: every time

Start `Test_Emulator` from Android Studio and wait for the home screen, then:

```bash
source .venv/bin/activate
adb root && sleep 3 && adb wait-for-device
adb shell pidof frida-server || adb shell /data/local/tmp/frida-server -D
./run.sh web
```

Open **Vulnerability Scanner → Dynamic Analysis** and upload an APK, or scan from the terminal:

```bash
python -m backend.dynamic_vuln_scanner.combined_scan path/to/file.apk
```

Reports are saved to `storage/dynamic_reports/`.

## Troubleshooting

- **Permission error at the device step:** a previous run was started with `sudo`, so APKPilot's lock folder in `/tmp` is owned by root. Remove it with `sudo rm -rf /tmp/apkpilot-locks-*` and run as a normal user.
- **`INSTALL_FAILED_DEPRECATED_SDK_VERSION`:** the APK targets a very old Android version. Install it once with `adb install --bypass-low-target-sdk-block path/to/file.apk`.
- **Frida times out while launching the app:** open the app once on the emulator and accept any permission-review or compatibility dialog, then scan again.
- **`adb root` fails:** the emulator uses a Google Play image; create one with a Google APIs image instead.
