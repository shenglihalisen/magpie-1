# 造一张自签的代码签名证书，并装进"当前用户"的受信任根 —— 只跑一次。
#
# 为什么用当前用户存储而不是 LocalMachine：
#   写 LocalMachine 要管理员权限，每次都得过 UAC；
#   当前用户存储足够让 Windows 认这个签名，且不影响系统里其他账户。
#
# 为什么自签就够：
#   这个 exe 只在自己机器上跑，不需要向任何人证明身份。
#   自签 + 本地信任能让 Authenticode 状态变成 Valid，
#   避免 SmartScreen 和部分杀软拿"无签名"当可疑特征。

$ErrorActionPreference = "Stop"

$subject = "CN=magpie-pi-gui, O=local"

# 已经有就不用重复造
$existing = Get-ChildItem Cert:\CurrentUser\My |
            Where-Object { $_.Subject -like "*CN=magpie-pi-gui*" } |
            Sort-Object NotAfter -Descending |
            Select-Object -First 1

if ($existing) {
    Write-Host ("已有证书: " + $existing.Thumbprint + " (到期 " + $existing.NotAfter + ")")
    $cert = $existing
} else {
    $cert = New-SelfSignedCertificate `
        -Type CodeSigningCert `
        -Subject $subject `
        -KeyUsage DigitalSignature `
        -FriendlyName "magpie-pi-gui local code signing" `
        -CertStoreLocation Cert:\CurrentUser\My `
        -NotAfter (Get-Date).AddYears(5)
    Write-Host ("已创建证书: " + $cert.Thumbprint)
}

# 导出公钥证书（不含私钥）
$cerPath = Join-Path $PSScriptRoot "magpie-pi-gui.cer"
Export-Certificate -Cert $cert -FilePath $cerPath -Force | Out-Null
Write-Host ("公钥已导出: " + $cerPath)

# 装进当前用户的受信任根。
# 用 certutil 而不是 Import-Certificate：后者要走 UI 确认，脚本里跑不了。
Write-Host "装进受信任根..."
& certutil -addstore -user Root $cerPath | Out-Null
if ($LASTEXITCODE -ne 0) {
    Write-Error "certutil 失败（退出码 $LASTEXITCODE）。可以手动双击 $cerPath，选'安装证书' → '受信任的根证书颁发机构'"
    exit 1
}
Write-Host "完成。现在可以跑 .\sign.ps1 给 exe 签名了。"
