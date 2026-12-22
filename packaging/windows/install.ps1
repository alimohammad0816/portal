# Download the latest Portal and install it, from PowerShell:
#   irm https://raw.githubusercontent.com/alimohammad0816/portal/main/packaging/windows/install.ps1 | iex
# A file fetched this way isn't marked as coming from the web, so SmartScreen
# has no question about it. Windows still asks for an administrator's OK.
& {
  $ErrorActionPreference = 'Stop'
  $ProgressPreference = 'SilentlyContinue'
  [Net.ServicePointManager]::SecurityProtocol = 'Tls12'
  if ([Environment]::OSVersion.Version.Build -lt 19041) { throw 'Portal needs Windows 10 22H2 or later.' }
  $release = Invoke-RestMethod 'https://api.github.com/repos/alimohammad0816/portal/releases/latest'
  $file = $release.assets | Where-Object name -Like '*-x64-setup.exe' | Select-Object -First 1
  $sums = $release.assets | Where-Object name -EQ 'SHA256SUMS'
  if (-not $file -or -not $sums) { throw "$($release.name) has no Windows installer. Look on https://github.com/alimohammad0816/portal/releases" }

  $dir = Join-Path ([IO.Path]::GetTempPath()) "portal-$([guid]::NewGuid())"
  New-Item -ItemType Directory $dir | Out-Null
  try {
    Write-Host "Downloading $($file.name)"
    $setup = Join-Path $dir $file.name
    Invoke-WebRequest $file.browser_download_url -OutFile $setup -UseBasicParsing
    Invoke-WebRequest $sums.browser_download_url -OutFile "$dir\SHA256SUMS" -UseBasicParsing
    $have = (Get-FileHash $setup -Algorithm SHA256).Hash
    if (-not (Select-String -Path "$dir\SHA256SUMS" -SimpleMatch "$have  $($file.name)")) { throw 'The download is damaged. Try again.' }
    Write-Host 'Installing'
    # Not -Wait, which also waits for whatever the installer leaves running.
    $p = Start-Process $setup '/S' -Verb RunAs -PassThru
    $null = $p.Handle
    $p.WaitForExit()
    if ($p.ExitCode) { throw "The installer failed (code $($p.ExitCode)). Run $($file.name) from the releases page to see why." }
    Write-Host 'Portal is installed: open it from the Start menu.'
  } finally {
    Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue
  }
}
