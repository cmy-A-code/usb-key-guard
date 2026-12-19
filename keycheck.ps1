# Chatbox USB 安全钥匙 - 校验库（PowerShell 实现）v2（2026-10-17 加固）
# 加固 v2（防"自模拟插入"）：
#   1. 指纹锚在盘上：指纹文件必须与钥匙同盘（<盘>:\key-fingerprint.json）——本机不再有参与校验的指纹副本
#   2. 钥匙与指纹必须位于【可移动盘】（DRIVE_REMOVABLE）——固定盘上的任何素材一律不作数
#   3. fail-closed：任何素材缺失/读取失败/异常 = 不通过
# 用法（点源后调用）：
#   . "$PSScriptRoot\keycheck.ps1"
#   $r = Test-CbxKey -Mode Fast|Deep    # $r.Ok / $r.Reason / $r.Letter / $r.FpPath / $r.FpHash

function Get-CbxDriveType([string]$letter) {
  try { return [int](New-Object System.IO.DriveInfo(($letter + ':\'))).DriveType } catch { return 0 }
}

function Get-CbxHashHex([string]$text, [byte[]]$keyBytes) {
  $sha = [System.Security.Cryptography.SHA256]::Create()
  try {
    $tb = [System.Text.Encoding]::ASCII.GetBytes($text)
    $buf = New-Object byte[] ($tb.Length + 1 + $keyBytes.Length)
    [System.Array]::Copy($tb, 0, $buf, 0, $tb.Length)
    $buf[$tb.Length] = 0
    [System.Array]::Copy($keyBytes, 0, $buf, $tb.Length + 1, $keyBytes.Length)
    $h = $sha.ComputeHash($buf)
    return ([System.BitConverter]::ToString($h) -replace '-', '').ToLowerInvariant()
  } finally { $sha.Dispose() }
}

function Get-CbxBytesHashHex([byte[]]$bytes) {
  $sha = [System.Security.Cryptography.SHA256]::Create()
  try {
    $h = $sha.ComputeHash($bytes)
    return ([System.BitConverter]::ToString($h) -replace '-', '').ToLowerInvariant()
  } finally { $sha.Dispose() }
}

function Get-CbxVolSerial([string]$letter) {
  try {
    $out = & fsutil fsinfo volumeinfo "${letter}:" 2>$null
    foreach ($ln in @($out)) {
      if ($ln -match '(?i)(serial|序列)' -and $ln -match '0x([0-9a-fA-F]{1,8})') {
        return $Matches[1].PadLeft(8, '0').ToUpperInvariant()
      }
    }
  } catch { }
  try {
    $v = Get-Volume -DriveLetter $letter -ErrorAction Stop
    if ($null -ne $v.SerialNumber) { return ('{0:X8}' -f [uint32]$v.SerialNumber) }
  } catch { }
  return $null
}

function Test-CbxKey {
  param([ValidateSet('Fast', 'Deep')][string]$Mode = 'Fast')
  $result = [pscustomobject]@{ Ok = $false; Reason = 'unknown'; Mode = $Mode; Letter = $null; Serial = $null; FpPath = $null; FpHash = $null }
  try {
    $hits = @()
    foreach ($ch in [char[]]'DEFGHIJKLMNOPQRSTUVWXYZ') {
      $c = [string]$ch
      try {
        if ((Get-CbxDriveType $c) -ne 2) { continue }   # Removable only
        $kp = $c + ':\cbx-key.dat'
        if (-not [System.IO.File]::Exists($kp)) { continue }
        $fi = New-Object System.IO.FileInfo $kp
        if ($fi.Length -ne 32) { continue }
        $kb = [System.IO.File]::ReadAllBytes($kp)
        if ($kb.Length -ne 32) { continue }
        $fpp = $c + ':\key-fingerprint.json'
        if (-not [System.IO.File]::Exists($fpp)) { continue }
        $fpb = [System.IO.File]::ReadAllBytes($fpp)
        if ($fpb.Length -gt 65536) { continue }
        $txt = [System.Text.Encoding]::UTF8.GetString($fpb).TrimStart([char]0xFEFF)
        $fp = $txt | ConvertFrom-Json
        if (-not $fp.fast) { continue }
        $want = ([string]$fp.fast).ToLowerInvariant()
        if ((Get-CbxHashHex 'ChatboxUSBKeyV1' $kb) -ne $want) { continue }
        $fph = Get-CbxBytesHashHex $fpb
        $hits += , @($c, $kp, $fpp, $fph, (([string]$fp.serial).ToUpperInvariant()))
      } catch { }
    }
    if ($hits.Count -eq 0) { $result.Reason = 'no-key'; return $result }

    if ($Mode -eq 'Fast') {
      $h = $hits[0]
      $result.Ok = $true; $result.Reason = 'ok'; $result.Letter = [string]$h[0]
      $result.FpPath = [string]$h[2]; $result.FpHash = [string]$h[3]
      return $result
    }
    foreach ($h in $hits) {
      $c = [string]$h[0]
      $s = Get-CbxVolSerial $c
      if ($s -and $h[4] -and ($s -eq $h[4])) {
        $result.Ok = $true; $result.Reason = 'ok'; $result.Letter = $c; $result.Serial = $s
        $result.FpPath = [string]$h[2]; $result.FpHash = [string]$h[3]
        return $result
      }
    }
    $result.Reason = 'clone-suspect'
    return $result
  } catch {
    $result.Reason = 'check-error'
    return $result
  }
}
