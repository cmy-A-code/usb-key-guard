# check-key.ps1 —— USB 安全钥匙校验（CLI 诊断工具）
# 用法: powershell -File check-key.ps1 [-Mode Fast|Deep]
# 退出码: 0=OK / 5=无有效钥匙（fail-closed）
param([ValidateSet('Fast', 'Deep')][string]$Mode = 'Fast')
. (Join-Path $PSScriptRoot 'keycheck.ps1')
$r = Test-CbxKey -Mode $Mode
if ($r.Ok) {
  Write-Output ("KEY-OK mode=$Mode letter=" + $r.Letter)
  exit 0
} else {
  Write-Output ("KEY-FAIL mode=$Mode reason=" + $r.Reason)
  exit 5
}
