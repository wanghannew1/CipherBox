# =============================================================================
# deploy\resign_server_cert_win.ps1
# Windows / PowerShell 5.1 下，用服务器上【现有的 CA】和【现有的 server.key】
# 重新签发 server.crt，不需要 Git / openssl / 任何额外软件。
#
# 用法（在服务器上，管理员 PowerShell）：
#   powershell -NoProfile -ExecutionPolicy Bypass -File deploy\resign_server_cert_win.ps1 `
#       -CertDir C:\code\cipherbox\server\certs -ServerIp 10.4.2.158
#
# 说明：
#   - CA 私钥/证书保持不变，客户端的 ca.crt 无需重新分发。
#   - 默认已经包含 DNS:localhost 和 IP:127.0.0.1，再追加 -ServerIp / -DnsName。
#   - 生成 server.crt.new 并验证链通过后才替换 server.crt；原文件自动备份。
#   - 替换后需要重启服务器进程（uvicorn 只在启动时读证书）。
# =============================================================================
[CmdletBinding()]
param(
    [string]$CertDir = "server\certs",
    [string[]]$ServerIp = @("10.4.2.158"),
    [string[]]$DnsName = @(),
    [int]$Days = 825
)
$ErrorActionPreference = "Stop"

function DerLen([int]$n) {
    if ($n -lt 128) { return ,([byte]$n) }
    $b = @(); $t = $n
    while ($t -gt 0) { $b = @([byte]($t -band 0xff)) + $b; $t = $t -shr 8 }
    return @([byte](0x80 -bor $b.Count)) + $b
}

# 把 openssl 老式 "BEGIN RSA PRIVATE KEY" (PKCS#1 DER) 包成 PKCS#8 DER
function Wrap-Pkcs1ToPkcs8([byte[]]$pkcs1) {
    $alg = [byte[]]@(0x30,0x0d,0x06,0x09,0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x01,0x01,0x05,0x00)
    $oct = [byte[]](@([byte]0x04) + (DerLen $pkcs1.Length) + $pkcs1)
    $body = [byte[]](@([byte]0x02,[byte]0x01,[byte]0x00) + $alg + $oct)
    return [byte[]](@([byte]0x30) + (DerLen $body.Length) + $body)
}

function Read-PrivateKey([string]$path) {
    $text = Get-Content -LiteralPath $path -Raw
    $pkcs1Label = $text -match 'BEGIN RSA PRIVATE KEY'
    $pkcs8Label = $text -match 'BEGIN PRIVATE KEY'
    if (-not $pkcs1Label -and -not $pkcs8Label) {
        throw "$path 不是可识别的 PEM 私钥（需要 BEGIN PRIVATE KEY 或 BEGIN RSA PRIVATE KEY）"
    }
    $clean = $text -replace '-----BEGIN (RSA )?PRIVATE KEY-----', '' -replace '-----END (RSA )?PRIVATE KEY-----', '' -replace '\s', ''
    $der = [Convert]::FromBase64String($clean)
    if ($pkcs1Label) { $der = Wrap-Pkcs1ToPkcs8 $der }
    $cng = [System.Security.Cryptography.CngKey]::Import(
        $der, [System.Security.Cryptography.CngKeyBlobFormat]::Pkcs8PrivateBlob)
    return New-Object System.Security.Cryptography.RSACng($cng)
}

function Read-Cert([string]$path) {
    $text = Get-Content -LiteralPath $path -Raw
    $clean = $text -replace '-----BEGIN CERTIFICATE-----', '' -replace '-----END CERTIFICATE-----', '' -replace '\s', ''
    $der = [Convert]::FromBase64String($clean)
    return New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList (,$der)
}

function Write-Pem([string]$path, [string]$label, [byte[]]$der) {
    $b64 = [Convert]::ToBase64String($der, [Base64FormattingOptions]::InsertLineBreaks)
    $pem = ("-----BEGIN {0}-----`n{1}`n-----END {0}-----`n" -f $label, $b64)
    [IO.File]::WriteAllText($path, $pem, [Text.Encoding]::ASCII)
}

# -- 0. 输入检查 ---------------------------------------------------------------
if (-not (Test-Path -LiteralPath $CertDir)) { throw "证书目录不存在: $CertDir" }
$CertDir = (Resolve-Path -LiteralPath $CertDir).Path
$caKeyPath = Join-Path $CertDir "ca.key"
$caCrtPath = Join-Path $CertDir "ca.crt"
$srvKeyPath = Join-Path $CertDir "server.key"
$srvCrtPath = Join-Path $CertDir "server.crt"
$newCrtPath = Join-Path $CertDir "server.crt.new"
foreach ($f in @($caKeyPath, $caCrtPath, $srvKeyPath, $srvCrtPath)) {
    if (-not (Test-Path -LiteralPath $f)) { throw "缺少文件: $f" }
}

# -- 1. 备份 -------------------------------------------------------------------
$stamp = Get-Date -Format "yyyyMMdd-HHmmss"
$backup = Join-Path $CertDir "server.crt.bak-$stamp"
Copy-Item -LiteralPath $srvCrtPath -Destination $backup -Force
Write-Host "[resign] 已备份: $backup"

# -- 2. 载入 CA 私钥/证书与服务器私钥 ---------------------------------------------
$caKey = Read-PrivateKey $caKeyPath
$caCert = Read-Cert $caCrtPath
$srvKey = Read-PrivateKey $srvKeyPath
$generator = [System.Security.Cryptography.X509Certificates.X509SignatureGenerator]::CreateForRSA(
    $caKey, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)

# -- 3. 构造请求 + SAN ----------------------------------------------------------
$req = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
    "CN=cipherbox-server", $srvKey,
    [System.Security.Cryptography.HashAlgorithmName]::SHA256,
    [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)

$san = [System.Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder]::new()
$dnsSet = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($d in (@("localhost") + $DnsName)) { if ($d) { [void]$dnsSet.Add($d) } }
foreach ($d in $dnsSet) { $san.AddDnsName($d) }
$ipSet = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($i in (@("127.0.0.1") + $ServerIp)) { if ($i) { [void]$ipSet.Add($i) } }
foreach ($i in $ipSet) { $san.AddIpAddress([Net.IPAddress]::Parse($i)) }
$req.CertificateExtensions.Add($san.Build())

$req.CertificateExtensions.Add(
    [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($false, $false, 0, $true))
$req.CertificateExtensions.Add(
    [System.Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new(
        [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::DigitalSignature -bor
        [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::KeyEncipherment, $true))
$eku = New-Object System.Security.Cryptography.OidCollection
[void]$eku.Add((New-Object System.Security.Cryptography.Oid("1.3.6.1.5.5.7.3.1")))
$req.CertificateExtensions.Add(
    [System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($eku, $false))

# -- 4. 用现有 CA 签发 ----------------------------------------------------------
$cert = $req.Create(
    $caCert.SubjectName, $generator,
    [DateTimeOffset]::UtcNow.AddMinutes(-5), [DateTimeOffset]::UtcNow.AddDays($Days),
    [Guid]::NewGuid().ToByteArray())

# -- 5. 验证链（CA 不匹配会在这里失败）------------------------------------------
$chain = New-Object System.Security.Cryptography.X509Certificates.X509Chain
$chain.ChainPolicy.ExtraStore.Add($caCert) | Out-Null
$chain.ChainPolicy.RevocationMode = [System.Security.Cryptography.X509Certificates.X509RevocationMode]::NoCheck
# 自签 CA 不在 Windows 根存储里；允许“未知 CA”，但仍校验签名与有效期
$chain.ChainPolicy.VerificationFlags =
    [System.Security.Cryptography.X509Certificates.X509VerificationFlags]::AllowUnknownCertificateAuthority
if (-not $chain.Build($cert)) {
    $status = ($chain.ChainStatus | ForEach-Object { $_.Status }) -join ", "
    throw "新证书链验证失败: $status （请确认 ca.key 与 ca.crt 是一对）"
}

# -- 6. 写出并替换 --------------------------------------------------------------
Write-Pem $newCrtPath "CERTIFICATE" $cert.RawData
Move-Item -LiteralPath $newCrtPath -Destination $srvCrtPath -Force
Write-Host "[resign] 已写入: $srvCrtPath"
Write-Host "[resign] SAN: DNS=$($dnsSet -join ',') / IP=$($ipSet -join ',')"
Write-Host "[resign] CA 未变，客户端 ca.crt 无需更新。"
Write-Host ""
Write-Host "下一步：重启服务器进程让证书生效："
Write-Host '  schtasks /End /TN "CipherBoxServer"'
Write-Host '  schtasks /Run /TN "CipherBoxServer"'
Write-Host "然后验证: curl.exe --cacert $caCrtPath https://${ServerIp}:8443/health"
