# key-status.ps1 - read-only probe: is the USB security key plugged in?
# 2026-11-28: this is the ONLY correct way to answer that question on this machine.
# Do NOT use Test-Path on a guessed filename (kf.dat is a retired VeraCrypt keyfile,
# not the key). The real key = <removable>:\\cbx-key.dat (32 bytes) + key-fingerprint.json.
# Usage (always run with -ExecutionPolicy Bypass; local policy defaults to Restricted):
#   powershell -NoProfile -ExecutionPolicy Bypass -File key-status.ps1
# Exit: 0 = key OK, 5 = no key / mismatch, 2 = keycheck.ps1 missing, 3 = probe error
$ErrorActionPreference = 'Continue'
$check = Join-Path $PSScriptRoot 'keycheck.ps1'
if (-not (Test-Path $check)) { 'KEYCHECK-MISSING'; exit 2 }
try { . $check } catch { 'KEYCHECK-LOAD-FAILED: ' + $_.Exception.Message; exit 3 }
if (-not (Get-Command Test-CbxKey -ErrorAction SilentlyContinue)) { 'TESTCBXKEY-NOT-LOADED'; exit 3 }
try { $r = Test-CbxKey -Mode Deep } catch { 'PROBE-ERROR: ' + $_.Exception.Message; exit 3 }
'Ok     : ' + $r.Ok
'Reason : ' + $r.Reason
'Letter : ' + $r.Letter
'Serial : ' + $r.Serial
'FpPath : ' + $r.FpPath
'FpHash : ' + $r.FpHash
'Mode   : ' + $r.Mode
if ($r.Ok) { exit 0 } else { exit 5 }
