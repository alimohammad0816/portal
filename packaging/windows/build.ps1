# Build the Windows installer around the compiled programs.
#   packaging/windows/build.ps1 out\portal-x.y.z-x64-setup.exe
# Expects portald, portal and portal-desktop in target\release. Everything
# from elsewhere is pinned by its checksum, or signed by Microsoft.
param([Parameter(Mandatory)][string]$Out)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$root = (Resolve-Path "$PSScriptRoot\..\..").Path
$work = "$root\target\windows"
$stage = "$work\stage"
Remove-Item $stage -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force "$work\downloads", $stage, "$stage\bin", "$stage\openvpn\ssl\modules", "$stage\licenses" | Out-Null

# Download once and unpack the zip or .msi next to it; the folder.
function Get-Pinned($url, $sha256) {
  $file = "$work\downloads\$(Split-Path $url -Leaf)"
  $good = { (Test-Path $file) -and (Get-FileHash $file -Algorithm SHA256).Hash -eq $sha256 }
  if (-not (& $good)) { curl.exe -fsSL --retry 3 -o $file $url; if ($LASTEXITCODE) { throw "downloading $url" } }
  if (-not (& $good)) { Remove-Item $file; throw "$url doesn't have the checksum $sha256" }
  # Unpacked anew each time: CI's cache of target keeps only some of it.
  $dir = "$file.unpacked"
  Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue
  if ($file -like '*.zip') { Expand-Archive $file $dir }
  else {
    $p = Start-Process msiexec -Wait -PassThru -ArgumentList '/a', "`"$file`"", '/qn', "TARGETDIR=`"$dir`""
    if ($p.ExitCode) { throw "unpacking $file ($($p.ExitCode))" }
  }
  $dir
}

$openvpn = Get-Pinned https://swupdate.openvpn.net/community/releases/OpenVPN-2.7.10-I001-amd64.msi `
  77B20C83628280422CA04D8979FF61E5871592283231B258EEC63AFD1E8F3BC3
$dco = Get-Pinned https://github.com/OpenVPN/ovpn-dco-win/releases/download/2.8.15/ovpn-dco-win-2.8.15-amd64.zip `
  a12f690000b6d9232fa929f2e8a9a3a1f07aa99f29b821aac9d36e08528d5701
$tap = Get-Pinned https://github.com/OpenVPN/tap-windows6/releases/download/9.27.0/dist.win10.zip `
  36e2609b7ceefedcb978ce5c48caf9e0e5af83423717c4e2e3c1d7ebca8f62a5
$nsis = Get-Pinned https://github.com/tauri-apps/binary-releases/releases/download/nsis-3.11/nsis-3.11.zip `
  c7d27f780ddb6cffb4730138cd1591e841f4b7edb155856901cdf5f214394fa1

$bin = (Get-ChildItem $openvpn -Recurse -Filter openvpn.exe)[0].DirectoryName
foreach ($f in 'openvpn.exe', 'tapctl.exe', 'libcrypto-3-x64.dll', 'libssl-3-x64.dll', 'libpkcs11-helper-1.dll', 'vcruntime140.dll') {
  Copy-Item "$bin\$f" "$stage\openvpn"
}
Copy-Item (Get-ChildItem $openvpn -Recurse -Filter legacy.dll)[0].FullName "$stage\openvpn\ssl\modules"
foreach ($system in 'win10', 'win11') {
  New-Item -ItemType Directory "$stage\drivers\$system" | Out-Null
  $from = (Get-ChildItem $dco -Recurse -Directory -Filter $system)[0].FullName
  Copy-Item "$from\*" "$stage\drivers\$system"
  Copy-Item "$tap\dist.win10\amd64\*" "$stage\drivers\$system" -Include *.inf, *.cat, *.sys
}
# Windows checks the drivers again; this says so before anyone installs them.
Get-ChildItem "$stage\drivers", "$stage\openvpn" -Recurse -Include *.cat, openvpn.exe, tapctl.exe | ForEach-Object {
  $s = Get-AuthenticodeSignature $_.FullName
  if ($s.Status -ne 'Valid') { throw "$($_.Name): signature is $($s.Status)" }
}

Copy-Item "$root\target\release\portald.exe", "$root\target\release\portal-desktop.exe" $stage
Copy-Item "$root\target\release\portal.exe" "$stage\bin"
Copy-Item "$root\LICENSE" "$stage\licenses\Portal.txt"
$n = 0
Get-ChildItem $openvpn -Recurse -Include license*.txt, COPYING*, *.license | ForEach-Object {
  Copy-Item $_.FullName "$stage\licenses\OpenVPN$(if ($n++) { "-$n" }).txt"
}
if (-not $n) { throw "OpenVPN's license is missing" }

$webview2 = "$work\downloads\MicrosoftEdgeWebview2Setup.exe"
if (-not (Test-Path $webview2)) { curl.exe -fsSL --retry 3 -o $webview2 'https://go.microsoft.com/fwlink/p/?LinkId=2124703' }
$s = Get-AuthenticodeSignature $webview2
if ($s.Status -ne 'Valid' -or $s.SignerCertificate.Subject -notlike '*O=Microsoft Corporation*') { throw 'the WebView2 installer is not from Microsoft' }

$version = [regex]::Match((Get-Content "$root\Cargo.toml" -Raw), '(?m)^version = "(.+)"').Groups[1].Value
New-Item -ItemType Directory -Force (Split-Path $Out) | Out-Null
$out = [IO.Path]::GetFullPath($Out, (Get-Location).Path)
& "$nsis\nsis-3.11\makensis.exe" -V2 "-DVERSION=$version" "-DSTAGE=$stage" "-DOUT=$out" "-DWEBVIEW2=$webview2" `
  "-DICON=$root\apps\desktop\src-tauri\icons\icon.ico" "$PSScriptRoot\portal.nsi"
if ($LASTEXITCODE) { throw 'makensis failed' }
Get-ChildItem $stage -Recurse -File | Resolve-Path -Relative
'{0} ({1:n1} MB)' -f $out, ((Get-Item $out).Length / 1MB)
