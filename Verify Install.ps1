$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$fail = $false

function Ok($m) { Write-Host "PASS: $m" -ForegroundColor Green }
function Bad($m) { Write-Host "FAIL: $m" -ForegroundColor Red; $script:fail = $true }

$expected = @{
    'dinput8.dll'         = 'CD46CEC63A0995899B98113D49519EA5C37656544EAFBC77D8C690616AA15F70'
    'steam_api64.dll'     = '191ED3C726A44E29AD8072B6EC8516464A16FCD8909CA9E8214322EF73503BF5'
}

foreach ($name in $expected.Keys) {
    $path = Join-Path $root $name
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { Bad "$name missing"; continue }
    $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $path).Hash
    if ($hash -eq $expected[$name]) { Ok "$name" } else { Bad "$name hash $hash" }
}

$appIdPath = Join-Path $root 'steam_appid.txt'
if (Test-Path -LiteralPath $appIdPath) {
    $appId = (Get-Content -LiteralPath $appIdPath -Raw).Trim()
    if ($appId -eq '480') { Ok 'steam_appid.txt = 480' } else { Bad "steam_appid.txt = '$appId', expected 480" }
} else { Bad 'steam_appid.txt missing' }

$keyPath = Join-Path $root 'ds2net_rsa.pub'
if (-not (Test-Path -LiteralPath $keyPath -PathType Leaf)) {
    Bad 'ds2net_rsa.pub missing'
} else {
    $text = Get-Content -LiteralPath $keyPath -Raw
    $size = (Get-Item -LiteralPath $keyPath).Length
    if ($text -match 'PRIVATE KEY') { Bad 'ds2net_rsa.pub contains a PRIVATE key; use the server public.key' }
    elseif ($text -notmatch 'BEGIN RSA PUBLIC KEY') { Bad 'ds2net_rsa.pub is not an RSA public key' }
    elseif ($size -gt 1000) { Bad "ds2net_rsa.pub is $size bytes; a public key is about 434" }
    else { Ok 'ds2net_rsa.pub is a public key' }
}

$iniPath = Join-Path $root 'ds2net.ini'
if (Test-Path -LiteralPath $iniPath) {
    $ip = (Select-String -Path $iniPath -Pattern '^\s*login_ip\s*=\s*(.+?)\s*$').Matches[0].Groups[1].Value
    $portLine = Select-String -Path $iniPath -Pattern '^\s*login_port\s*=\s*(.+?)\s*$'
    $port = if ($portLine) { [int]$portLine.Matches[0].Groups[1].Value } else { 50031 }
    if ($ip -match '^(127\.|HOST_|YOUR_)') { Write-Host "NOTE: login_ip = $ip (edit for a real host)" -ForegroundColor Yellow }
    else {
        Ok "login_ip = $ip"
        $tcp = Test-NetConnection -ComputerName $ip -Port $port -WarningAction SilentlyContinue
        if ($tcp.TcpTestSucceeded) { Ok "TCP ${ip}:${port} reachable" }
        else { Bad "TCP ${ip}:${port} not reachable (host offline, firewall, or wrong IP)" }
    }
} else { Bad 'ds2net.ini missing' }

if ($fail) { Write-Host 'RESULT: FAIL' -ForegroundColor Red; exit 1 }
Write-Host 'RESULT: PASS' -ForegroundColor Green
