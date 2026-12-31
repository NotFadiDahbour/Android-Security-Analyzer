# start-scan.ps1
# One command to get the scanner ready.

Set-ExecutionPolicy -Scope Process Bypass -Force
.\.venv\Scripts\Activate.ps1
$env:Path += ";$env:LOCALAPPDATA\Android\Sdk\platform-tools"

Write-Host "Checking emulator..."
$devs = adb devices | Select-String "emulator-"
if (-not $devs) {
    Write-Host "No emulator is running. Start Test_Emulator in Android Studio first."
    exit 1
}

Write-Host "Restarting adb as root..."
adb root | Out-Null
Start-Sleep 3
adb wait-for-device

# Note: $pid is a read-only automatic variable in PowerShell, so use a different name.
$fridaPid = adb shell pidof frida-server 2>$null
if (-not $fridaPid) {
    Write-Host "Starting frida-server..."
    adb shell /data/local/tmp/frida-server -D
    Start-Sleep 1
}

Write-Host "Ready."
Write-Host "Run a scan with:"
Write-Host "  python -m backend.dynamic_vuln_scanner.combined_scan path\to\file.apk"
