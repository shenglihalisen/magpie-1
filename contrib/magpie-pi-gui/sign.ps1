# 给 magpie-pi-gui.exe 签名（自签证书，本机信任）
#
# 为什么需要：Go 编译出来的 exe 没有签名，加上它启动 ssh 子进程、
# 写 HKCU 启动项，行为特征和木马重合，杀软会拦。
# 自签名 + 把根证书装进当前用户的受信任根，至少让 Windows 认这个签名。
#
# 注意：签名是追加在 exe 末尾的，每次 go build 之后都要重新跑这个脚本。
#
# 首次使用（只需一次）：
#   powershell -ExecutionPolicy Bypass -File .\make-cert.ps1
# 每次编译后：
#   powershell -ExecutionPolicy Bypass -File .\sign.ps1

$ErrorActionPreference = "Stop"

$exe = Join-Path $PSScriptRoot "magpie-pi-gui.exe"
if (-not (Test-Path $exe)) {
    Write-Error "找不到 $exe，先 go build"
    exit 1
}

# 按主体名找证书，不写死指纹，换机器也能用
$cert = Get-ChildItem Cert:\CurrentUser\My |
        Where-Object { $_.Subject -like "*CN=magpie-pi-gui*" } |
        Sort-Object NotAfter -Descending |
        Select-Object -First 1

if (-not $cert) {
    Write-Error "没有签名证书，先跑 .\make-cert.ps1"
    exit 1
}

Write-Host ("用证书: " + $cert.Subject + " (到期 " + $cert.NotAfter + ")")
$sig = Set-AuthenticodeSignature -FilePath $exe -Certificate $cert
Write-Host ("签名状态: " + $sig.Status)

if ($sig.Status -ne "Valid") {
    Write-Host ("提示: " + $sig.StatusMessage)
    Write-Host "根证书没装的话，跑一下 make-cert.ps1 里那条 certutil 命令"
    exit 2
}
Write-Host "OK"
