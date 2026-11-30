# setup_windows.ps1
# Automates Windows client-capture setup for SentinelNet:
#   1. Lists capture interfaces (tshark -D) and lets you pick the LAN adapter.
#   2. Detects that adapter's ICS subnet (default 192.168.137.0/24) and writes it.
#   3. Updates config.yaml (capture.interface, capture.tshark_path, monitored_subnet).
#   4. Re-launches elevated and runs the bootstrapper (run_windows.bat).
#
# Run from the sentinelnet folder. It will self-elevate if needed.

param(
    [string]$Config = "config.yaml",
    [string]$Tshark = "C:\Program Files\Wireshark\tshark.exe"
)

# --- self-elevate ---------------------------------------------------------
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host "Not elevated - re-launching as Administrator..."
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = "powershell.exe"
    $psi.Arguments = "-ExecutionPolicy Bypass -File `"$PSCommandPath`" -Config `"$Config`" -Tshark `"$Tshark`""
    $psi.Verb = "runas"
    try { [System.Diagnostics.Process]::Start($psi) | Out-Null } catch { Write-Error "Elevation cancelled."; exit 1 }
    exit
}

$ErrorActionPreference = "Stop"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $here

if (-not (Test-Path $Tshark)) {
    Write-Host "tshark not found at $Tshark - checking PATH..."
    $Tshark = (Get-Command tshark -ErrorAction SilentlyContinue).Source
    if (-not $Tshark) { Write-Error "tshark not installed. Install Wireshark first."; exit 1 }
}

# --- 1. list interfaces ----------------------------------------------------
Write-Host ""
Write-Host "=== Capture interfaces (tshark -D) ===" -ForegroundColor Cyan
$ifaceLines = & $Tshark -D 2>&1
$ifaceLines | ForEach-Object { Write-Host $_ }
$ifaces = @()
foreach ($line in $ifaceLines) {
    # tshark -D prints: "N. \\Device\\NPF_{GUID} (Friendly Name)"
    # The capture device is only the \\Device\\... token; the parenthesised
    # text is a human-readable description and must NOT be passed to -i.
    if ($line -match '^\s*(\d+)\.\s+(\S+)(?:\s+\((.*)\))?\s*$') {
        $dev  = $matches[2].Trim()
        $desc = if ($matches[3]) { $matches[3].Trim() } else { $dev }
        $ifaces += [pscustomobject]@{ Num = [int]$matches[1]; Device = $dev; Name = $desc }
    }
}
if ($ifaces.Count -eq 0) { Write-Error "No interfaces reported by tshark."; exit 1 }

Write-Host ""
$choice = Read-Host "Enter the number of the LAN (client-facing) adapter"
$selected = $ifaces | Where-Object { $_.Num -eq [int]$choice } | Select-Object -First 1
if (-not $selected) { Write-Error "Invalid selection."; exit 1 }
$lanDevice = $selected.Device
$lanName   = $selected.Name
Write-Host "Selected LAN adapter: $lanName ($lanDevice)" -ForegroundColor Green

# --- 2. detect ICS subnet -----------------------------------------------
# Find the IPv4 address assigned to that adapter.
$ip = $null
try {
    $adapter = Get-NetAdapter -Name $lanName -ErrorAction Stop
    $addr = Get-NetIPAddress -InterfaceIndex $adapter.ifIndex -AddressFamily IPv4 -ErrorAction Stop | Select-Object -First 1
    $ip = $addr.IPAddress
} catch {
    # fallback: parse ipconfig
    $ip = $null
}
if (-not $ip) {
    Write-Host "Could not auto-detect IP on '$lanName'. Using default 192.168.137.1."
    $ip = "192.168.137.1"
}
# derive /24 subnet
$parts = $ip.Split('.')
$subnet = "$($parts[0]).$($parts[1]).$($parts[2]).0/24"
Write-Host "Detected LAN IP: $ip  -> monitored_subnet: $subnet" -ForegroundColor Green

$useDefault = Read-Host "Use this subnet? [Y/n]"
if ($useDefault -match '^[Nn]') {
    $subnet = Read-Host "Enter monitored subnet (e.g. 192.168.137.0/24)"
}

# --- 3. update config.yaml -----------------------------------------------
if (-not (Test-Path $Config)) { Write-Error "config.yaml not found in $here"; exit 1 }
$cfg = Get-Content $Config -Raw

# capture.interface  (device path, e.g. \Device\NPF_{GUID})
$cfg = [regex]::Replace($cfg, '(?m)^(\s*interface:\s*).*$', "`${1}$lanDevice")
# capture.tshark_path
# tshark path is written verbatim (backslashes are literal in YAML)
$cfg = [regex]::Replace($cfg, '(?m)^(\s*tshark_path:\s*).*$', "`${1}$Tshark")
# monitored_subnet
$cfg = [regex]::Replace($cfg, '(?m)^(\s*monitored_subnet:\s*).*$', "`${1}$subnet")

# backup
Copy-Item $Config "$Config.bak" -Force
Set-Content $Config $cfg -Encoding UTF8
Write-Host ""
Write-Host "Updated $Config (backup saved as $Config.bak)" -ForegroundColor Green
Write-Host "  capture.interface     = $lanDevice"
Write-Host "  capture.tshark_path  = $Tshark"
Write-Host "  monitored_subnet     = $subnet"

# --- 4. run bootstrapper ---------------------------------------------------
Write-Host ""
Write-Host "Launching bootstrapper (run_windows.bat)..." -ForegroundColor Cyan
$bat = Join-Path $here "run_windows.bat"
if (Test-Path $bat) {
    & cmd.exe /c "`"$bat`""
} else {
    & python bootstrap.py
}
