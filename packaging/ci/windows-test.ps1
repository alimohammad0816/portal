# Install Portal on this PC and use it for real: connect to an OpenVPN server
# in WSL and check DNS, the kill switch, split tunneling, a crash, and that
# disconnecting and uninstalling put everything back. Changes the network and
# needs administrator rights, so it's for CI runners.
#
#   packaging/ci/windows-test.ps1 portal-x.y.z-x64-setup.exe
#
# GitHub gives up on a runner that's behind the VPN for long, so CI does
# each -Part on a PC of its own. Without it, all of them run.
param([Parameter(Mandatory)][string]$Setup, [int]$Part, [switch]$Really)
$ProgressPreference = 'SilentlyContinue'
$PSNativeCommandUseErrorActionPreference = $false
$Setup = (Resolve-Path $Setup).Path
$dir = "$env:ProgramFiles\Portal"
$cli = "$dir\bin\portal.exe"
$work = "$env:RUNNER_TEMP\portal-test"
New-Item -ItemType Directory -Force $work | Out-Null

# A test that got stuck could leave the PC without internet, and GitHub
# without an answer. So another PowerShell does the work, for so long.
if (-not $Really) {
  $p = Start-Process pwsh "-NoProfile -File `"$PSCommandPath`" `"$Setup`" -Part $Part -Really" -PassThru -WindowStyle Hidden `
    -RedirectStandardOutput "$work\out.txt" -RedirectStandardError "$work\err.txt"
  $null = $p.Handle
  $code = if ($p.WaitForExit($(if ($Part) { 7 } else { 15 }) * 60000)) { $p.ExitCode } else {
    $state = & {
      '--- stuck; the state at that point'
      Get-Process portal, portald, openvpn, tapctl, pnputil, curl, wsl, portal-desktop, *setup* -ErrorAction SilentlyContinue | ForEach-Object { "$($_.Id) $($_.Name) since $($_.StartTime.ToString('T')) $($_.CommandLine)" }
      Get-Content "$dir\data\portald.log" -Tail 30 -ErrorAction SilentlyContinue
      Get-NetAdapter -IncludeHidden Portal*, eth*, vEth* -ErrorAction SilentlyContinue | ForEach-Object { "$($_.Name): $($_.Status)" }
    }
    $p.Kill($true)
    1
  }
  sc.exe config portald start= disabled | Out-Null
  Stop-Process -Name portald, openvpn, portal, portal-desktop -Force -ErrorAction SilentlyContinue
  if (Test-Path "$dir\portald.exe") { $u = Start-Process "$dir\portald.exe" uninstall -PassThru -WindowStyle Hidden; $null = $u.WaitForExit(60000) }
  Get-Content "$work\out.txt"
  Get-Content "$work\err.txt" -Tail 10
  $state
  curl.exe -s -m 10 -o NUL -w 'internet afterwards: %{http_code}\n' https://api.github.com/
  exit $code
}

$build = [Environment]::OSVersion.Version.Build
$byApp = $build -ge 26100
$start = Get-Date
$passed = 0
$failed = @()

# Print only what a person has to read: every check, and why one failed.
function Check($name, [scriptblock]$test) {
  $script:trace = @()
  $from = Get-Date
  try { $ok = [bool](& $test | Select-Object -Last 1) } catch { $ok = $false; Trace "$_" }
  $took = ((Get-Date) - $from).TotalSeconds
  if ($ok) { $script:passed++; "ok    {0} ({1:n1}s)" -f $name, $took }
  else {
    $script:failed += $name
    "FAIL  {0} ({1:n1}s)" -f $name, $took
    $script:trace | Select-Object -Last $(if ($name -match '^(test server|uninstalls|connects)') { 24 } else { 4 }) | ForEach-Object { "      $_" }
  }
}
function Section($name) {
  "--- {0} [{1:n0}s]" -f $name, ((Get-Date) - $start).TotalSeconds
}
function Doing($number) { -not $Part -or $Part -eq $number }
function Trace($line) { $script:trace += "$line" }
# Try again until it holds or the seconds are over.
function Within($seconds, [scriptblock]$test) {
  $end = (Get-Date).AddSeconds($seconds)
  while ($true) {
    if (& $test | Select-Object -Last 1) { return $true }
    if ((Get-Date) -gt $end) { return $false }
    Start-Sleep -Milliseconds 400
  }
}
# Run the command line; whether it worked. What it said is in $said.
function Portal {
  $how = [Diagnostics.ProcessStartInfo]::new($cli)
  $how.RedirectStandardOutput = $how.RedirectStandardError = $true
  $args | ForEach-Object { $how.ArgumentList.Add($_) }
  $p = [Diagnostics.Process]::Start($how)
  $texts = $p.StandardOutput.ReadToEndAsync(), $p.StandardError.ReadToEndAsync()
  $code = if ($p.WaitForExit(60000)) { $p.ExitCode } else { $p.Kill($true); 'no answer in a minute' }
  $script:said = ($texts.Result -join '').Trim()
  Trace "portal $args -> $code $said"
  $code -eq 0
}
# Run an installer; its exit code.
function Run($file, $arguments, $seconds = 180) {
  $p = Start-Process $file $arguments -PassThru
  $null = $p.Handle
  if ($p.WaitForExit($seconds * 1000)) { $p.ExitCode } else { $p.Kill($true); "still running after $seconds seconds" }
}
function StateIs($state) { (Portal status) -and $said.StartsWith($state) }
# Fetch a page: 'tunnel' if the VPN's pretend internet answered, 'direct' if
# the real one did, 'refused' or 'nothing' otherwise.
function Fetch($url, $tool = 'curl.exe', $more = @()) {
  $out = & $tool -s -g -i -m 5 @more $url 2>&1 | Out-String
  $code = $LASTEXITCODE
  $how = if ($out -match 'via-tunnel') { 'tunnel' } elseif ($code -eq 0 -and $out) { 'direct' } elseif ($code -eq 7) { 'refused' } else { 'nothing' }
  Trace "$tool $more $url -> $how (code $code)"
  $how
}
function Tunneled { (Fetch @args) -eq 'tunnel' }
function Direct { (Fetch @args) -eq 'direct' }
function Refused { (Fetch @args) -eq 'refused' }
function AddressOf($name) {
  try { $ip = [Net.Dns]::GetHostAddresses($name, 'InterNetwork')[0].ToString() } catch { $ip = "$($_.Exception.InnerException.Message)" }
  Trace "$name is $ip"
  $ip
}
function Pretend($name) { (AddressOf $name) -like '198.18.*' }
function Real($name) { $ip = AddressOf $name; $ip -match '^\d+\.' -and $ip -notlike '198.18.*' }
function Up($name) { (Get-NetAdapter $name -ErrorAction SilentlyContinue).Status -eq 'Up' }
function Routes { (Get-NetRoute -PolicyStore ActiveStore | Where-Object { $_.RouteMetric -eq 5470 }).Count }
function Table { Get-NetRoute -PolicyStore ActiveStore | Where-Object DestinationPrefix -NotMatch '^(ff|224|255|fe80)' | ForEach-Object { "$($_.DestinationPrefix) $($_.NextHop) $($_.InterfaceAlias)" } | Sort-Object }
# By their provider, which itself stays listed: a rule in Windows Firewall
# is called Portal too.
function Filters {
  $all = netsh wfp show filters file=- verbose=on | Out-String
  $all = [regex]::Match($all, '(?s)<filters.*</filters>').Value
  [regex]::Matches($all, '<providerKey>\{5b7a2b1e-7d2c-4a51-9d57-70f7a1005470\}</providerKey>')
}
# Ask a DNS server oneself, like programs that don't use the system's
# resolver: the address it gave, or 'nothing'.
function Lookup($name, $server) {
  $u = [Net.Sockets.UdpClient]::new()
  $u.Client.ReceiveTimeout = 2000
  $q = [byte[]](0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0)
  foreach ($l in $name.Split('.')) { $q += [byte]$l.Length; $q += [Text.Encoding]::ASCII.GetBytes($l) }
  $q += [byte[]](0, 0, 1, 0, 1)
  try {
    $u.Connect($server, 53)
    $null = $u.Send($q, $q.Length)
    $from = [Net.IPEndPoint]::new([Net.IPAddress]::Any, 0)
    $r = $u.Receive([ref]$from)
    $got = $r[-4..-1] -join '.'
  } catch { $got = 'nothing' } finally { $u.Dispose() }
  Trace "$name from $server is $got"
  $got
}
function Rules { @(Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig' -ErrorAction SilentlyContinue).Count }
function Same($a, $b) { $d = Compare-Object @($a) @($b); $d | ForEach-Object { Trace "$($_.SideIndicator) $($_.InputObject)" }; -not $d }

$route = Get-NetRoute 0.0.0.0/0 | Sort-Object { $_.RouteMetric + $_.InterfaceMetric } | Select-Object -First 1
$nic = $route.InterfaceAlias
$me = (Get-NetIPAddress -InterfaceIndex $route.ifIndex -AddressFamily IPv4)[0].IPAddress
"Windows build $build, network $nic ($me), session $((Get-Process -Id $PID).SessionId)"

Section 'a server'
$env:WSL_UTF8 = '1'
$rootfs = "$work\alpine.tar.gz"
curl.exe -fsSL --retry 3 -o $rootfs https://dl-cdn.alpinelinux.org/alpine/v3.25/releases/x86_64/alpine-minirootfs-3.25.1-x86_64.tar.gz
if ((Get-FileHash $rootfs).Hash -ne 'b1382140c8e6c1b83d2aa7a1e2f1ea96d049110e9e75f79ea64af63ec0fa5a53') { throw 'wrong Alpine' }
# Newer systems have WSL 2: a machine of its own on a second network. In
# WSL 1 the server shares this PC's network.
$wsl = if ($byApp) { 2 } else { 1 }
wsl --import vpn "$work\vpn" $rootfs --version $wsl 2>&1 | Out-String | Write-Host
function Linux($path) { "/mnt/$($path.Substring(0, 1).ToLower())$($path.Substring(2).Replace('\', '/'))" }
$address = if ($wsl -eq 2) { '""' } else { $me }
wsl -d vpn -- sh -c "sh $(Linux "$PSScriptRoot\windows-server.sh") $address $(Linux $work)" 2>&1 | Out-String | Write-Host
function ServerUp {
  $script:server = Start-Process wsl -PassThru -WindowStyle Hidden -RedirectStandardOutput "$work\server.log" `
    -RedirectStandardError "$work\server-errors.log" -ArgumentList '-d', 'vpn', '--', 'openvpn', '--cd', '/srv/vpn', '--config', 'server.conf'
  Within 15 { (Get-Content "$work\server.log" -Raw -ErrorAction SilentlyContinue) -match 'Initialization Sequence Completed' }
}
function ServerDown { wsl -d vpn -- pkill openvpn; Within 5 { $server.HasExited } | Out-Null }
# Whether something for this address went through the tunnel.
function Seen($ip) {
  $line = wsl -d vpn -- grep -F "$ip " /srv/vpn/seen.log
  Trace "seen in the tunnel: $line"
  [bool]$line
}
Check 'test server starts' {
  if (ServerUp) { return $true }
  Get-Content "$work\server.log", "$work\server-errors.log" -Tail 12 -ErrorAction SilentlyContinue | ForEach-Object { Trace $_ }
  Trace "exited: $($server.HasExited) $($server.ExitCode); $(wsl -d vpn -- ps -o pid,args 2>&1 | Out-String)"
  $false
}
if ($failed) { 'Nothing to connect to.'; exit 1 }
$routesBefore = Table
$pathBefore = [Environment]::GetEnvironmentVariable('Path', 'Machine')
$driversBefore = (pnputil /enum-drivers | Select-String 'ovpn-dco|oemvista').Count

Section 'install'
# The way the README says, with this file standing in for the latest release.
Check 'installs with the script' {
  function Invoke-RestMethod { @{ name = 'test'; assets = @((Split-Path $script:Setup -Leaf), 'SHA256SUMS' | ForEach-Object { [pscustomobject]@{ name = $_; browser_download_url = $_ } }) } }
  function Invoke-WebRequest($url, $OutFile, [switch]$UseBasicParsing) {
    if ($url -eq 'SHA256SUMS') { "$((Get-FileHash $script:Setup).Hash.ToLower())  $(Split-Path $script:Setup -Leaf)" | Set-Content $OutFile } else { Copy-Item $script:Setup $OutFile }
  }
  try { Invoke-Expression (Get-Content "$PSScriptRoot\..\windows\install.ps1" -Raw) 6>$null } catch { Trace $_ }
  Trace (Get-Content "$dir\data\install.log" -ErrorAction SilentlyContinue)
  Test-Path "$dir\uninstall.exe"
}
Check 'service runs' { (Get-Service portald).Status -eq 'Running' }
Check 'service answers' { Within 15 { Portal status } }
Check 'has its adapters' { $a = Get-NetAdapter Portal, 'Portal TAP'; Trace ($a.InterfaceDescription -join ', '); $a.Count -eq 2 }
Check 'command line is in PATH' { [Environment]::GetEnvironmentVariable('Path', 'Machine').Split(';') -contains "$dir\bin" }
Check 'only administrators see its data' {
  $who = (Get-Acl "$dir\data").Access.IdentityReference.Value | Sort-Object -Unique
  Trace ($who -join ', ')
  Same $who 'BUILTIN\Administrators', 'NT AUTHORITY\SYSTEM'
}
$password = [guid]::NewGuid().ToString() + 'aA1!'
net user portaltest $password /add /y | Out-Null
$other = [pscredential]::new('portaltest', (ConvertTo-SecureString $password -AsPlainText -Force))
function AsOther($arguments) {
  $log = "$env:PUBLIC\portal-other.txt"
  $p = Start-Process $cli $arguments -Credential $other -WorkingDirectory $env:PUBLIC -Wait -PassThru -RedirectStandardError $log -WindowStyle Hidden
  Trace "as another user: $arguments -> $($p.ExitCode) $(Get-Content $log -Raw)"
  $p.ExitCode -eq 0
}
Check 'other accounts see the status' { AsOther 'status' }
if ((Get-Process -Id $PID).SessionId -eq 0) {
  Check "background accounts can't control it" { -not (AsOther 'settings firewall=off') -and (Get-Content "$env:PUBLIC\portal-other.txt" -Raw) -match 'administrator' }
}

function FullTunnel {
  Check 'an address is reached through the tunnel' { Within 5 { Tunneled http://1.0.0.1/ } }
  Check 'names are the tunnel''s' { Within 5 { Pretend 'www.example.com' } }
  Check 'a named site is reached through the tunnel' { Tunneled http://some.example.com/ }
  Check 'IPv6 too' { Tunneled 'http://[2a01::5]/' }
}
Check 'imports a profile' { (Portal import "$work\Test.ovpn") -and (Portal import "$work\Old.ovpn") }
# OpenVPN's log with the time of each line, to see what takes long.
function Slowest([scriptblock]$what) {
  $how = [Diagnostics.ProcessStartInfo]::new($cli)
  $how.RedirectStandardOutput = $true
  'log', '--follow' | ForEach-Object { $how.ArgumentList.Add($_) }
  $p = [Diagnostics.Process]::Start($how)
  $reader = Start-ThreadJob { param($p) while ($null -ne ($l = $p.StandardOutput.ReadLine())) { [pscustomobject]@{ at = Get-Date; line = $l } } } -ArgumentList $p
  Start-Sleep 1
  & $what
  Start-Sleep 1
  $p.Kill()
  $lines = @($reader | Wait-Job -Timeout 5 | Receive-Job)
  for ($i = 1; $i -lt $lines.Count; $i++) {
    $gap = ($lines[$i].at - $lines[$i - 1].at).TotalSeconds
    if ($gap -gt 0.15) { Trace ("{0:n2}s between: {1}  ||  {2}" -f $gap, $lines[$i - 1].line, $lines[$i].line) }
  }
}
Check 'connects at once, every time' {
  $times = foreach ($i in 1..10) {
    $from = Get-Date
    if (-not (Portal connect Test)) { $null = Portal log; $said.Split("`n") | Select-Object -Last 22 | ForEach-Object { Trace $_ }; return $false }
    ((Get-Date) - $from).TotalSeconds
    $null = Portal disconnect
  }
  # The first time may take longer, until a setting of the adapter counts.
  if ($times[0] -lt 5 -and ($times | Select-Object -Skip 1 | Measure-Object -Maximum).Maximum -lt 2) { return $true }
  Slowest { $null = Portal connect Test }
  Trace (Get-NetIPInterface -InterfaceAlias Portal | ForEach-Object { "$($_.AddressFamily) DAD $($_.DadTransmits) $($_.DadRetransmitTimeMs)" })
  $null = Portal disconnect
  Trace (($times | ForEach-Object { '{0:n1}s' -f $_ }) -join ' ')
  $false
}
$null = Portal disconnect

if (Doing 1) {
Section 'full tunnel'
Check 'connects' { Portal connect Test }
Check 'uses data channel offload' { (Up 'Portal') -and -not (Up 'Portal TAP') }
FullTunnel
Check 'has its rules' { $n = (Rules); $f = @(Filters).Count; Trace "$n DNS, $f firewall"; $n -gt 0 -and $f -gt 9 }
Check 'a socket bound to the network is refused' { (Fetch http://1.0.0.1/ curl.exe @('--interface', $me)) -notin 'direct', 'tunnel' }
# This server has a route of its own on GitHub's network.
Check 'the network''s DNS server gets nothing' {
  $a = Lookup www.example.com 168.63.129.16
  $a -eq 'nothing' -or $a -like '198.18.*'
}
Check 'status shows the tunnel address' { (Portal status) -and $said -match 'ip 10\.8\.0\.' }

Section 'service crash'
Stop-Process -Name portald -Force
Check 'comes back after a crash' { Within 20 { StateIs disconnected } }
Check 'leaves no OpenVPN behind' { Within 5 { -not (Get-Process openvpn -ErrorAction SilentlyContinue | Where-Object Path -Like "$dir\*") } }
Check 'DNS is back' { Within 8 { Real 'example.org' } }
Check 'the internet is back' { Within 8 { Direct http://1.0.0.1/ } }
Check 'routes are as before' { Same $routesBefore (Table) }
Check 'connects again' { Portal connect Test }

Section 'kill switch'
ServerDown
Check 'notices that the server is gone' { Within 25 { StateIs connecting } }
Check 'refuses the internet meanwhile' { Refused http://1.0.0.1/ }
$null = ServerUp
Check 'reconnects by itself' { Within 40 { StateIs connected } }
Check 'works after reconnecting' { Within 10 { Tunneled http://1.0.0.1/ } }
$null = Portal disconnect
}

$app = "$work\other-curl.exe"
Copy-Item "$env:SystemRoot\System32\curl.exe" $app
$run = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
if (Doing 2) {
Section 'split: everything but the listed'
# The pretend internet has no country lists, so before connecting.
Check 'takes rules' { Portal split add 1.1.1.1 2a01::/16 example.net '*.wikipedia.org' country:IR }
Check 'gets the country''s ranges' { Within 40 { Get-ChildItem "$dir\data" -Recurse -Filter ir.txt } }
Check 'other DNS servers answer without it' { (Lookup www.example.com 8.8.8.8) -ne 'nothing' }
$null = Portal connect Test
Check 'turns on while connected' { Portal split on }
Check 'listed address goes directly' { Within 15 { Direct http://1.1.1.1/ } }
Check 'listed name goes directly' { Within 10 { Direct http://example.net/ } }
Check 'listed subdomain goes directly' { Within 5 { Direct http://en.wikipedia.org/ } }
Check 'listed IPv6 is refused, as there is none' { Refused 'http://[2a01::5]/' }
Check 'the rest stays in the tunnel' { Tunneled http://1.0.0.1/ }
Check 'other names too' { Tunneled http://some.example.com/ }
Check 'other IPv6 too' { Tunneled 'http://[2606:4700::1]/' }
Check 'country ranges are routed' { Within 40 { $n = Routes; Trace "$n routes"; $n -gt 1000 } }
Check 'lookups past the system are refused' { (Lookup de.wikipedia.org 8.8.8.8) -eq 'nothing' }
Check 'without its route it''s refused, not tunneled' {
  Remove-NetRoute 1.1.1.1/32 -Confirm:$false
  (Fetch http://1.1.1.1/) -ne 'tunnel'
}
Check 'the route comes back' { Within 40 { Direct http://1.1.1.1/ } }
Check 'none of it was in the tunnel' { -not (Seen 1.1.1.1) -and -not (Seen 2a01::5) }
$null = Portal split remove country:IR
Check 'a removed country''s routes go' { Within 20 { (Routes) -lt 100 } }
if ($byApp) {
  Check 'takes an app' { Portal split add $app }
  Check 'the app goes directly' { Within 10 { Direct http://1.0.0.1/ $app } }
  Check 'others don''t' { Tunneled http://1.0.0.1/ }
  Check 'the app can be taken off' { (Portal split remove $app) -and (Within 5 { Tunneled http://1.0.0.1/ $app }) }
} else {
  Check 'refuses app rules' { -not (Portal split add $app) }
}

$null = Portal disconnect
}

function OnlyListed {
  Check 'listed address uses the tunnel' { Within 10 { Tunneled http://1.1.1.1/ } }
  Check 'listed name uses the tunnel' { Within 5 { Tunneled http://example.net/ } }
  Check 'listed IPv6 uses the tunnel' { Tunneled 'http://[2a01::5]/' }
  Check 'the rest goes directly' { Direct http://1.0.0.1/ }
  Check 'other names too' { Direct http://example.org/ }
  Check 'other IPv6 stays out of it' { (Fetch 'http://[2606:4700::1]/') -ne 'tunnel' }
}
if (Doing 3) {
Section 'split: only the listed'
$null = Portal split add 1.1.1.1 2a01::/16 example.net '*.wikipedia.org'
$null = Portal split on
$null = Portal split mode include
Check 'connects in this mode' { Portal connect Test }
OnlyListed
if ($byApp) {
  Check 'an app can use the tunnel' { (Portal split add $app) -and (Within 10 { Tunneled http://1.0.0.1/ $app }) }
  $null = Portal split remove $app
}

Section 'without data channel offload'
$null = Portal disconnect
Check 'connects with an older profile' { Portal connect Old }
Check 'uses the other adapter' { (Up 'Portal TAP') -and -not (Up 'Portal') }
OnlyListed
$null = Portal split off
$null = Portal split mode exclude
$null = Portal disconnect
Check 'connects for everything' { Portal connect Old }
FullTunnel
$null = Portal split on
Check 'listed address goes directly' { Within 15 { Direct http://1.1.1.1/ } }
$null = Portal split off

$null = Portal disconnect
}

if (Doing 4) {
Section 'after disconnecting'
$null = Portal connect Test
Check 'disconnects' { Portal disconnect }
Check 'is disconnected' { Within 10 { StateIs disconnected } }
Check 'no rules are left' { $n = (Rules); $f = @(Filters).Count; Trace "$n DNS, $f firewall"; $n -eq 0 -and $f -eq 0 }
Check 'routes are as before' { Same $routesBefore (Table) }
Check 'DNS is as before' { Within 5 { Real 'www.example.org' } }
Check 'the internet works' { Direct http://1.0.0.1/ }

Section 'the app'
# Its window is a web page that can be asked and clicked from here.
# As a policy, since the variable for this is ignored for administrators.
$policy = 'HKLM:\SOFTWARE\Policies\Microsoft\Edge\WebView2\AdditionalBrowserArguments'
$null = New-Item $policy -Force
Set-ItemProperty $policy 'portal-desktop.exe' '--remote-debugging-port=9223'
function Ask($method, $params) {
  if (-not $page) { throw 'no window' }
  $script:asked++
  $text = [Text.Encoding]::UTF8.GetBytes((@{ id = $asked; method = $method; params = $params } | ConvertTo-Json -Depth 5 -Compress))
  $limit = [Threading.CancellationTokenSource]::new(20000).Token
  $page.SendAsync([ArraySegment[byte]]::new($text), [Net.WebSockets.WebSocketMessageType]::Text, $true, $limit).Wait()
  while ($true) {
    $got = [IO.MemoryStream]::new()
    do {
      $part = [byte[]]::new(65536)
      $r = $page.ReceiveAsync([ArraySegment[byte]]::new($part), $limit).Result
      $got.Write($part, 0, $r.Count)
    } until ($r.EndOfMessage)
    $reply = [Text.Encoding]::UTF8.GetString($got.ToArray()) | ConvertFrom-Json
    if ($reply.id -eq $asked) { return $reply.result }
  }
}
function Js($code) {
  $r = Ask 'Runtime.evaluate' @{ expression = $code; awaitPromise = $true; returnByValue = $true }
  Trace "$code -> $($r.result.value | ConvertTo-Json -Compress) $($r.exceptionDetails.exception.description)"
  $r.result.value
}
function Shows($text) { Js "document.body.innerText.includes('$text')" }
function Press($label) { Js "(b => { b?.click(); return !!b })([...document.querySelectorAll('button')].find(b => b.innerText.trim() === '$label' || b.ariaLabel === '$label'))" }
Add-Type -Namespace Win -Name User -MemberDefinition '[DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);'
Check 'opens' {
  $script:gui = Start-Process "$dir\portal-desktop.exe" -PassThru
  $ok = Within 40 {
    try { $t = @(Invoke-RestMethod http://127.0.0.1:9223/json).Where{ $_.type -eq 'page' } } catch { $t = $null; $why = "$_" }
    if ($t) {
      $script:page = [Net.WebSockets.ClientWebSocket]::new()
      $page.ConnectAsync($t[0].webSocketDebuggerUrl, [Threading.CancellationToken]::None).Wait()
    }
    $page.State -eq 'Open'
  }
  $gui.Refresh()
  Trace "window '$($gui.MainWindowTitle)', exited: $($gui.HasExited)"
  if (-not $ok) { Trace "$why $((Invoke-WebRequest http://127.0.0.1:9223/json).Content)"; Get-Process msedgewebview2 -ErrorAction SilentlyContinue | Where-Object CommandLine -NotLike '*--type=*' | ForEach-Object { Trace $_.CommandLine } }
  $script:window = $gui.MainWindowHandle
  $ok -and $gui.MainWindowTitle -eq 'Portal' -and [Win.User]::IsWindowVisible($window)
}
Check 'lists the profiles' { Within 15 { (Shows 'Old') -and (Shows 'Not connected') } }
Check 'its button connects' { (Press 'Connect') -and (Within 20 { StateIs connected }) }
Check 'shows it' { Within 5 { (Shows 'Connected') -and (Shows '10.8.0.') } }
function Picture($name) {
  $data = try { (Ask 'Page.captureScreenshot' @{ format = 'webp'; quality = 40 }).data } catch { $null }
  if ($data) { [IO.File]::WriteAllBytes("$work\$name.webp", [Convert]::FromBase64String($data)) }
}
Picture main
Check 'its button disconnects' { (Press 'Disconnect') -and (Within 10 { StateIs disconnected }) }
Check "offers app rules only where they work ($byApp)" {
  $null = Press 'Settings'
  (Within 5 { Shows 'Sites and IP ranges' }) -and (Shows 'Add app') -eq $byApp
}
Start-Sleep 1
Picture settings
Check 'finds programs' { (Js "window.__TAURI_INTERNALS__.invoke('list_apps').then(a => a.length)") -gt 0 }
Check 'knows the network' { [bool](Js "window.__TAURI_INTERNALS__.invoke('current_network').then(n => n?.name)") }
function StartsAtLogin($on) { Js "window.__TAURI_INTERNALS__.invoke('get_prefs').then(p => window.__TAURI_INTERNALS__.invoke('set_prefs', { prefs: { ...p, launch_at_login: $on } })).then(p => p.launch_at_login)" }
Check 'can start with Windows' { (StartsAtLogin 'true') -and (Get-ItemProperty $run).Portal -match 'portal-desktop.exe" --hidden$' }
Check 'closing the window keeps it running' { (Press 'Hide window') -and (Within 5 { -not [Win.User]::IsWindowVisible($window) }) -and -not $gui.HasExited }

Section 'always-on firewall'
$null = Portal settings firewall=always
Check 'refuses while disconnected' { Refused http://1.0.0.1/ }
Stop-Service portald
Check 'also without the service' { Refused http://1.0.0.1/ }
Start-Service portald
Check 'connects through it' { Within 10 { Portal connect Test } }
Check 'works through it' { Within 10 { Tunneled http://1.0.0.1/ } }
$null = Portal disconnect
$null = Portal settings firewall=auto
Check 'can be lifted' { Within 5 { Direct http://1.0.0.1/ } }

Section 'install over'
$null = Portal connect Test
Check 'installs over a running connection' { (Run $Setup '/S') -eq 0 }
Check 'service answers again' { Within 20 { Portal status } }
Check 'keeps profiles' { (Portal list) -and $said -match 'Test' }
$null = Portal disconnect
}

Section 'remove'
Copy-Item "$dir\data\portald.log" "$work\portald.log"
cmdkey /generic:io.github.alimohammad0816.Portal:test /user:test /pass:test | Out-Null
Check 'uninstalls within a minute' {
  $from = Get-Date
  $p = Start-Process "$dir\uninstall.exe" '/S', '/PURGE' -PassThru
  $null = $p.Handle
  $seen = @{}
  $gone = Within 240 {
    # What it's busy with, for when it takes long.
    foreach ($q in Get-Process | Where-Object { $_.StartTime -ge $from -and -not $seen[$_.Id] }) {
      $seen[$q.Id] = $q
      Trace ("{0:n0}s: {1}" -f ((Get-Date) - $from).TotalSeconds, ($q.CommandLine ?? $q.Name))
    }
    -not (Test-Path $dir)
  }
  $took = ((Get-Date) - $from).TotalSeconds
  Trace ("{0:n0}s: folder gone: $gone; $(if (Test-Path $dir) { (Get-ChildItem $dir -Recurse).FullName -join ' ' })" -f $took)
  Get-Content "$env:TEMP\portal-uninstall.log" -ErrorAction SilentlyContinue | ForEach-Object { Trace $_ }
  $gone -and $took -lt 60
}
Check 'no service is left' { -not (Get-Service portald -ErrorAction SilentlyContinue) }
Check 'no app is left' { -not (Get-Process portal-desktop -ErrorAction SilentlyContinue) -and -not (Get-ItemProperty $run).Portal -and -not (Test-Path "$env:APPDATA\io.github.alimohammad0816.Portal") -and -not (Test-Path "$env:LOCALAPPDATA\io.github.alimohammad0816.Portal") }
Check 'no passwords are left' { -not (cmdkey /list | Select-String 'alimohammad0816') }
Check 'no adapters are left' { -not (Get-NetAdapter Portal* -IncludeHidden -ErrorAction SilentlyContinue) }
Check 'no drivers are left' { (pnputil /enum-drivers | Select-String 'ovpn-dco|oemvista').Count -eq $driversBefore }
Check 'no rules are left' { (Rules) -eq 0 -and @(Filters).Count -eq 0 -and -not (Get-NetFirewallRule -DisplayName Portal -ErrorAction SilentlyContinue) }
Check 'PATH is as before' { [Environment]::GetEnvironmentVariable('Path', 'Machine') -eq $pathBefore }
Check 'routes are as before' { Same $routesBefore (Table) }
Check 'the internet works without it' { Direct http://1.0.0.1/ }

net user portaltest /delete | Out-Null
ServerDown
if ($failed) {
  '--- service log'
  Get-Content "$work\portald.log" | Where-Object { $_ -notmatch 'settings changed' } | ForEach-Object { $_.Substring([Math]::Min(11, $_.Length)) } | Select-Object -Last 60
}
''
"$passed passed, $($failed.Count) failed [{0:n0}s]" -f ((Get-Date) - $start).TotalSeconds
if ($failed) { $failed | ForEach-Object { "failed: $_" }; exit 1 }
