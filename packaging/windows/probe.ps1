$ErrorActionPreference = 'Continue'
[Environment]::OSVersion.Version.ToString()
(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion') | % { "$($_.ProductName) $($_.DisplayVersion) $($_.CurrentBuild).$($_.UBR)" }
$w = "$env:RUNNER_TEMP\probe"; mkdir $w | Out-Null; cd $w
curl.exe -fsSLO https://swupdate.openvpn.net/community/releases/OpenVPN-2.7.10-I001-amd64.msi
(Get-FileHash *.msi).Hash
Get-AuthenticodeSignature *.msi | % { "$($_.Status) $($_.SignerCertificate.Subject)" }
Start-Process msiexec -Wait -ArgumentList '/a', "$w\OpenVPN-2.7.10-I001-amd64.msi", '/qn', "TARGETDIR=$w\x"
Get-ChildItem x -Recurse -File | ? { $_.Name -notmatch '\.(html|txt|ovpn)$' } | % { "$($_.Length) $($_.FullName.Substring($w.Length))" }
$before = (pnputil /enum-drivers | Select-String 'ovpn|tap' | Out-String).Trim(); "drivers before: $before"
foreach ($inf in Get-ChildItem x -Recurse -Filter *.inf) {
  Get-AuthenticodeSignature (Get-ChildItem $inf.Directory -Filter *.cat)[0].FullName | % { "$($inf.Name): $($_.Status) $($_.SignerCertificate.Subject)" }
  pnputil /add-driver $inf.FullName /install | Select-Object -Last 4
}
$tapctl = (Get-ChildItem x -Recurse -Filter tapctl.exe)[0].FullName
& $tapctl create --hwid ovpn-dco --name Portal 2>&1
& $tapctl create --hwid root\tap0901 --name 'Portal TAP' 2>&1
& $tapctl list 2>&1
Get-NetAdapter | Format-Table -Auto Name, InterfaceDescription, Status, ifIndex | Out-String
$sig = @'
[DllImport("kernel32", CharSet=CharSet.Unicode)] public static extern IntPtr LoadLibrary(string n);
[DllImport("kernel32", CharSet=CharSet.Ansi)] public static extern IntPtr GetProcAddress(IntPtr h, string n);
'@
$k = Add-Type -MemberDefinition $sig -Name K -Namespace P -PassThru
"FwpmConnectionPolicyAdd0: " + $k::GetProcAddress($k::LoadLibrary('fwpuclnt.dll'), 'FwpmConnectionPolicyAdd0')
netsh int ipv4 show global | Select-String -Pattern 'olic'
Get-NetTCPConnection -State Listen | ? LocalPort -in 53,1194 | Format-Table -Auto LocalAddress, LocalPort, OwningProcess | Out-String
Get-NetUDPEndpoint | ? LocalPort -eq 53 | Format-Table -Auto LocalAddress, OwningProcess | Out-String
"IPv6: " + (Get-NetRoute -DestinationPrefix '::/0' -ErrorAction SilentlyContinue | Out-String)
Get-DnsClientServerAddress -AddressFamily IPv4 | Format-Table -Auto | Out-String
"WebView2: " + (Get-ItemProperty 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}' -ErrorAction SilentlyContinue).pv
query user
exit 0
