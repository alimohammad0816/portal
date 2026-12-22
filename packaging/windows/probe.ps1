$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
$w = "$env:RUNNER_TEMP\probe"; mkdir $w | Out-Null; cd $w
function T($m) { "[{0:n0}s] {1}" -f ((Get-Date) - $script:t0).TotalSeconds, $m }
$t0 = Get-Date
curl.exe -fsSLO https://swupdate.openvpn.net/community/releases/OpenVPN-2.7.10-I001-amd64.msi
curl.exe -fsSL -o dco.zip https://github.com/OpenVPN/ovpn-dco-win/releases/download/2.8.15/ovpn-dco-win-2.8.15-amd64.zip
curl.exe -fsSL -o tap.zip https://github.com/OpenVPN/tap-windows6/releases/download/9.27.0/dist.win10.zip
Expand-Archive dco.zip dco; Expand-Archive tap.zip tap
Start-Process msiexec -Wait -ArgumentList '/a', "$w\OpenVPN-2.7.10-I001-amd64.msi", '/qn', "TARGETDIR=$w\x"
T 'downloaded'
$build = [Environment]::OSVersion.Version.Build
$d = if ($build -ge 22000) { 'win11' } else { 'win10' }
foreach ($inf in "dco\$d\ovpn-dco.inf", 'tap\dist.win10\amd64\OemVista.inf') {
  Get-ChildItem (Split-Path $inf) -Filter *.cat | % { $s = Get-AuthenticodeSignature $_.FullName; "$($_.Name): $($s.Status) $($s.SignerCertificate.Subject)" }
  pnputil /add-driver $inf /install | Out-String
}
T 'drivers'
$bin = (Get-ChildItem x -Recurse -Filter openvpn.exe)[0].DirectoryName
& "$bin\tapctl.exe" create --hwid ovpn-dco --name Portal 2>&1
& "$bin\tapctl.exe" create --hwid root\tap0901 --name 'Portal TAP' 2>&1
& "$bin\tapctl.exe" list 2>&1
T 'adapters'
Get-NetAdapter | Format-Table -Auto Name, InterfaceDescription, Status, ifIndex | Out-String

"--- NRPT"
$job = Start-Job {
  $u = [Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new([Net.IPAddress]::Parse('127.0.0.153'), 53))
  while ($true) {
    $e = [Net.IPEndPoint]::new(0, 0); $q = $u.Receive([ref]$e)
    $q[2] = 0x81; $q[3] = 0x80
    $type = $q[$q.Length - 3]; if ($q[11] -gt 0) { $n = 12; while ($q[$n]) { $n += $q[$n] + 1 }; $type = $q[$n + 2]; $q = $q[0..($n + 4)]; $q[10] = 0; $q[11] = 0 }
    if ($type -eq 1) { $q[7] = 1; $q = $q + [byte[]](0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 5, 0, 4, 198, 18, 0, 7) }
    [void]$u.Send([byte[]]$q, $q.Length, $e)
  }
}
Start-Sleep 3
$k = 'HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig\{5b7a2b1e-7d2c-4a51-9d57-70f7a1000001}'
New-Item $k -Force | Out-Null
New-ItemProperty $k Version -Value 2 -PropertyType DWord | Out-Null
New-ItemProperty $k ConfigOptions -Value 8 -PropertyType DWord | Out-Null
New-ItemProperty $k Name -Value @('.') -PropertyType MultiString | Out-Null
New-ItemProperty $k GenericDNSServers -Value '127.0.0.153' -PropertyType String | Out-Null
ipconfig /flushdns | Out-Null
foreach ($i in 1..4) { T ("example.com -> " + ((Resolve-DnsName example.com -Type A -QuickTimeout -ErrorAction SilentlyContinue).IPAddress -join ',')); Start-Sleep 1 }
T ("getaddrinfo -> " + ([Net.Dns]::GetHostAddresses('www.example.org') -join ','))
Remove-Item $k -Recurse
ipconfig /flushdns | Out-Null
foreach ($i in 1..3) { T ("after removal -> " + ((Resolve-DnsName example.com -Type A -QuickTimeout -ErrorAction SilentlyContinue).IPAddress -join ',')); Start-Sleep 1 }
Stop-Job $job; Receive-Job $job

"--- WSL"
$env:WSL_UTF8 = '1'
wsl --version 2>&1 | Select-Object -First 3
wsl --status 2>&1 | Out-String
wsl --install -d Ubuntu-24.04 --no-launch 2>&1 | Select-Object -Last 3
T 'wsl installed'
wsl -d Ubuntu-24.04 -u root -- uname -a 2>&1
T 'wsl started'
wsl -d Ubuntu-24.04 -u root -- sh -c 'apt-get update -qq; DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends openvpn iptables dnsmasq-base python3 >/dev/null 2>&1; openvpn --version | head -1; ls -l /dev/net/tun; ip -br a' 2>&1
T 'wsl packages'
Get-NetAdapter -IncludeHidden | ? Status -eq Up | Format-Table -Auto Name, InterfaceDescription, ifIndex | Out-String
exit 0
