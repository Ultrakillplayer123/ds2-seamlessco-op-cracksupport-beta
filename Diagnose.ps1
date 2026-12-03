$ErrorActionPreference = 'SilentlyContinue'
$hostIp = '10.84.146.245'
$port = 50031
$out = Join-Path $PSScriptRoot 'diagnose.txt'
Start-Transcript -LiteralPath $out -Force | Out-Null

"=== DS2 co-op diagnostic $(Get-Date -Format o) ==="
"User: $(whoami)"
"Script folder: $PSScriptRoot"

"`n--- ds2net.ini ---"
$ini = Join-Path $PSScriptRoot 'ds2net.ini'
if (Test-Path -LiteralPath $ini) {
    Get-Content -LiteralPath $ini
} else {
    "ds2net.ini NOT FOUND next to this script"
}

"`n--- All IPv4 ---"
Get-NetIPAddress -AddressFamily IPv4 | Select-Object IPAddress,PrefixLength,InterfaceAlias | Format-Table -AutoSize

"`n--- ZeroTier IPv4 ---"
Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.InterfaceAlias -match 'ZeroTier' } |
    Select-Object IPAddress,PrefixLength,InterfaceAlias | Format-Table -AutoSize

"--- Route to ${hostIp} ---"
Find-NetRoute -RemoteIPAddress $hostIp |
    Select-Object IPAddress,InterfaceAlias,NextHop,RouteMetric | Format-Table -AutoSize

"--- TCP ${hostIp}:${port} ---"
$t = Test-NetConnection -ComputerName $hostIp -Port $port -WarningAction SilentlyContinue
"TcpTestSucceeded = $($t.TcpTestSucceeded)"
"RemoteAddress = $($t.RemoteAddress)"
"SourceAddress = $($t.SourceAddress)"
"InterfaceAlias = $($t.InterfaceAlias)"

"--- Is ${hostIp} assigned to THIS PC? (conflict check) ---"
$local = Get-NetIPAddress -AddressFamily IPv4 -IPAddress $hostIp -ErrorAction SilentlyContinue
if ($local) { "WARNING: $hostIp is assigned to a local adapter: $($local.InterfaceAlias)" } else { "OK: $hostIp is not a local address" }

"--- Local listeners on port ${port} ---"
Get-NetTCPConnection -State Listen -LocalPort $port -ErrorAction SilentlyContinue |
    Select-Object LocalAddress,LocalPort,OwningProcess | Format-Table -AutoSize

"--- Ping ${hostIp} ---"
Test-Connection -ComputerName $hostIp -Count 2 -ErrorAction SilentlyContinue |
    Select-Object Address,ResponseTime,StatusCode | Format-Table -AutoSize

"--- Game process ---"
Get-Process -Name DarkSoulsII -ErrorAction SilentlyContinue |
    Select-Object Id,SessionId,Path | Format-Table -AutoSize

"--- Outbound block rules ---"
Get-NetFirewallRule -Enabled True -Direction Outbound -Action Block |
    Select-Object DisplayName,Profile | Format-Table -AutoSize

"--- Block rules tied to a program ---"
Get-NetFirewallRule -Enabled True -Action Block | ForEach-Object {
    $r = $_
    $a = $r | Get-NetFirewallApplicationFilter
    if ($a.Program -and $a.Program -ne 'Any') {
        [pscustomobject]@{ Name = $r.DisplayName; Dir = $r.Direction; Program = $a.Program }
    }
} | Format-Table -AutoSize

"--- Antivirus ---"
Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName AntiVirusProduct -ErrorAction SilentlyContinue |
    Select-Object displayName,productState | Format-Table -AutoSize

"`n=== MONITOR $(Get-Date -Format 'HH:mm:ss') ==="
"Launch Dark Souls II now and click through to the login screen."
"Sampling port $port every 1s for 120s. Leave this window open."
$end = (Get-Date).AddSeconds(120)
$last = ''
while ((Get-Date) -lt $end) {
    $conns = Get-NetTCPConnection -RemotePort $port -ErrorAction SilentlyContinue
    if ($conns) {
        foreach ($c in $conns) {
            $pname = (Get-Process -Id $c.OwningProcess -ErrorAction SilentlyContinue).ProcessName
            $line = "$(Get-Date -Format 'HH:mm:ss') local=$($c.LocalAddress):$($c.LocalPort) remote=$($c.RemoteAddress):$($c.RemotePort) state=$($c.State) pid=$($c.OwningProcess) ($pname)"
            if ($line -ne $last) { $line; $last = $line }
        }
    }
    Start-Sleep -Seconds 1
}
"=== end $(Get-Date -Format 'HH:mm:ss') ==="

Stop-Transcript | Out-Null
