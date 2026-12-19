# setup-key.ps1 v2 —— 生成/重配 USB 安全钥匙（安全体系 U 盘化 · 2026-10-17 加固）
# v2 约束（防"自模拟插入"）：
#   1. 必须有一块【可移动盘】在场（钥匙+指纹都写到这块盘上；无盘=拒绝）
#   2. 自动找盘：恰一块可移动盘->用它；多块或零块->拒绝（多块时用 -Drive X 显式指定）
#   3. 所有配钥匙操作写 audit.log 留痕
# 用法:
#   powershell -File setup-key.ps1              # 自动（唯一可移动盘）
#   powershell -File setup-key.ps1 -Drive E     # 显式指定
param([string]$Drive = '', [switch]$Quiet)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'keycheck.ps1')

$root = Split-Path -Parent $PSScriptRoot
$audit = Join-Path $root 'audit.log'
function Say($m) { if (-not $Quiet) { Write-Output $m } }
function AuditLog($m) { try { ("{0} [usb-key] {1}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $m) | Add-Content -Path $audit -Encoding UTF8 } catch { } }

# ---- 找盘（仅可移动盘）----
$candidates = @()
foreach ($ch in [char[]]'DEFGHIJKLMNOPQRSTUVWXYZ') {
  $c = [string]$ch
  if ((Get-CbxDriveType $c) -eq 2) {
    if ([System.IO.Directory]::Exists(($c + ':\'))) { $candidates += $c }
  }
}
$letter = ''
if ($Drive -ne '') {
  $d = $Drive.TrimEnd(':', '\').ToUpperInvariant()
  if ($candidates -notcontains $d) { Write-Output "SETUP-FAIL: 指定盘 $d 不是可移动盘或不在场（可用: $($candidates -join ',')）"; exit 2 }
  $letter = $d
} else {
  if ($candidates.Count -eq 1) { $letter = $candidates[0] }
  elseif ($candidates.Count -eq 0) { Write-Output 'SETUP-FAIL: 未检测到可移动盘（钥匙必须配置在可移动盘上）'; exit 2 }
  else { Write-Output ("SETUP-FAIL: 检测到多块可移动盘（" + ($candidates -join ',') + "），请用 -Drive X 显式指定"); exit 2 }
}

$driveRoot = "${letter}:\"
$serial = Get-CbxVolSerial $letter
if (-not $serial) { Write-Output "SETUP-FAIL: 无法读取 $letter 卷序列号"; exit 2 }

# ---- 生成 32 字节随机钥匙 ----
$bytes = New-Object byte[] 32
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }

# ---- 写钥匙（盘上）----
$keyPath = $driveRoot + 'cbx-key.dat'
if (Test-Path -LiteralPath $keyPath) {
  & attrib.exe -h -s $keyPath | Out-Null
  Remove-Item -LiteralPath $keyPath -Force -ErrorAction SilentlyContinue
}
[System.IO.File]::WriteAllBytes($keyPath, $bytes)
& attrib.exe +h +s $keyPath | Out-Null
Say ("钥匙已写入: $keyPath （32B 随机，隐藏+系统）")

# ---- 指纹写入【同一块盘】（锚在盘上）----
$fast = Get-CbxHashHex 'ChatboxUSBKeyV1' $bytes
$fp = [ordered]@{
  version    = 2
  created    = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
  domain     = 'ChatboxUSBKeyV1'
  key_name   = 'cbx-key.dat'
  key_size   = 32
  serial     = $serial
  fast       = $fast
  created_by = 'setup-key.ps1 v2'
  note       = '指纹锚（在盘上，与钥匙同盘；校验只读本文件。换盘/重配后重跑 setup-key.ps1）'
}
$json = $fp | ConvertTo-Json -Depth 4
[System.IO.File]::WriteAllText(($driveRoot + 'key-fingerprint.json'), $json, (New-Object System.Text.UTF8Encoding($true)))
Say ("指纹已写入盘上: " + $driveRoot + 'key-fingerprint.json （serial=' + $serial + '）')

AuditLog ("SETUP key generated on ${letter}: (source=setup-key.ps1 v2; operator pid=$PID)")

# ---- 自校验 ----
$r1 = Test-CbxKey -Mode Fast
$r2 = Test-CbxKey -Mode Deep
if ($r1.Ok -and $r2.Ok) {
  Say ("SETUP-OK: 自校验通过（Fast=" + $r1.Letter + " / Deep=" + $r2.Letter + "）")
  exit 0
} else {
  Write-Output ("SETUP-FAIL: 自校验未通过（Fast=" + $r1.Reason + " / Deep=" + $r2.Reason + "）")
  exit 1
}
