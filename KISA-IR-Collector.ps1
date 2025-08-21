<#
.SYNOPSIS
  KISA IR Collector (Windows) - one-shot collection for initial triage.
.DESCRIPTION
  Collects volatile and semi-volatile artifacts to a timestamped folder, then zips it.
  Uses built-in PowerShell/cmd utilities; optionally leverages Sysinternals if present.
  Tested on Windows 10/11 and Windows Server 2016+ (PowerShell 5.1+).

  Run in an elevated PowerShell:
    powershell -ExecutionPolicy Bypass -File .\KISA-IR-Collector.ps1
#>

[CmdletBinding()]
param(
  [int]$EventDays = 7,
  [string]$OutRoot = "C:\IR-Collection",
  [switch]$IncludeLargeLogs,
  [switch]$Quiet
)

function Write-Log {
  param([string]$Message)
  $ts = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
  if (-not $Quiet) { Write-Host "[$ts] $Message" }
  Add-Content -Path $Global:LogFile -Value "[$ts] $Message"
}

function Test-Admin {
  $id = [Security.Principal.WindowsIdentity]::GetCurrent()
  $p = New-Object Security.Principal.WindowsPrincipal($id)
  return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function New-CaseFolder {
  $hostname = $env:COMPUTERNAME
  $stamp = Get-Date -Format "yyyyMMdd_HHmmss"
  $case = Join-Path $OutRoot "$hostname-$stamp"
  New-Item -ItemType Directory -Path $case -Force | Out-Null
  $Global:CaseDir = $case
  $Global:LogFile = Join-Path $case "collector.log"
  New-Item -ItemType File -Path $Global:LogFile -Force | Out-Null
  Write-Log "Case folder: $case"
  $sub = "system","network","processes","security","persistence","eventlogs","files","registry","misc"
  foreach ($s in $sub) { New-Item -ItemType Directory -Path (Join-Path $case $s) -Force | Out-Null }
}

function Save-Command {
  param([string]$Command, [string]$OutFile)
  try {
    Write-Log "Run: $Command"
    cmd.exe /c "$Command" | Out-File -FilePath $OutFile -Encoding UTF8 -Width 4096
  } catch {
    Write-Log "ERROR running: $Command --> $($_.Exception.Message)"
  }
}

function Hash-File {
  param([string]$Path)
  try {
    $h = Get-FileHash -Path $Path -Algorithm SHA256
    "$($h.Hash) *$($h.Path)"
  } catch { "" }
}

function Collect-System {
  Write-Log "Collecting system info"
  Get-ComputerInfo | Out-File (Join-Path $CaseDir "system\computerinfo.txt")
  systeminfo | Out-File (Join-Path $CaseDir "system\systeminfo.txt")
  wmic os get Caption,Version,BuildNumber,LastBootUpTime /format:list | Out-File (Join-Path $CaseDir "system\wmic_os.txt")
  Get-HotFix | Sort-Object InstalledOn -Descending | Export-Csv -NoTypeInformation (Join-Path $CaseDir "system\hotfixes.csv")
  gpresult /r /scope computer | Out-File (Join-Path $CaseDir "system\gpresult_computer.txt")
  gpresult /r /scope user | Out-File (Join-Path $CaseDir "system\gpresult_user.txt")
  Get-ScheduledTask | Select-Object TaskName,TaskPath,State,Author,Actions | Export-Csv -NoTypeInformation (Join-Path $CaseDir "system\scheduled_tasks.csv")
  Get-CimInstance Win32_StartupCommand | Select-Object Name,Location,Command,User | Export-Csv -NoTypeInformation (Join-Path $CaseDir "persistence\\startup_commands.csv")
  # Users & groups
  net user | Out-File (Join-Path $CaseDir "security\net_user.txt")
  net localgroup administrators | Out-File (Join-Path $CaseDir "security\local_admins.txt")
  Get-LocalUser | Export-Csv -NoTypeInformation (Join-Path $CaseDir "security\local_users.csv") -ErrorAction SilentlyContinue
  Get-LocalGroupMember -Group "Administrators" -ErrorAction SilentlyContinue | Export-Csv -NoTypeInformation (Join-Path $CaseDir "security\local_admin_members.csv")
}

function Collect-Network {
  Write-Log "Collecting network info"
  ipconfig /all | Out-File (Join-Path $CaseDir "network\ipconfig_all.txt")
  arp -a | Out-File (Join-Path $CaseDir "network\arp.txt")
  route print | Out-File (Join-Path $CaseDir "network\route.txt")
  netstat -abno | Out-File (Join-Path $CaseDir "network\netstat_abno.txt")
  try { Get-NetTCPConnection | Export-Csv -NoTypeInformation (Join-Path $CaseDir "network\Get-NetTCPConnection.csv") } catch {}
  Get-NetAdapter | Select-Object Name,InterfaceDescription,MacAddress,Status | Export-Csv -NoTypeInformation (Join-Path $CaseDir "network\netadapters.csv")
  # Firewall
  try { Get-NetFirewallProfile | Export-Csv -NoTypeInformation (Join-Path $CaseDir "network\firewall_profiles.csv") } catch {}
  try { Get-NetFirewallRule | Select-Object Name,DisplayName,Direction,Action,Enabled | Export-Csv -NoTypeInformation (Join-Path $CaseDir "network\firewall_rules.csv") } catch {}
  # DNS cache
  try { Get-DnsClientCache | Export-Csv -NoTypeInformation (Join-Path $CaseDir "network\dns_cache.csv") } catch {}
}

function Collect-Processes {
  Write-Log "Collecting process/module info"
  Get-Process | Select-Object Name,Id,Path,StartTime,CPU,PM,WS,Company | Export-Csv -NoTypeInformation (Join-Path $CaseDir "processes\process_list.csv")
  # Hash binaries of running processes (where path exists)
  $out = Join-Path $CaseDir "processes\process_hashes.txt"
  New-Item -ItemType File -Path $out -Force | Out-Null
  $seen = @{}
  foreach ($p in Get-Process | Where-Object { $_.Path } | Select-Object -ExpandProperty Path -Unique) {
    if (-not $seen.ContainsKey($p)) {
      $seen[$p] = 1
      $line = Hash-File -Path $p
      if ($line) { Add-Content -Path $out -Value $line }
    }
  }
  # Loaded drivers
  Get-CimInstance Win32_SystemDriver | Select-Object Name,State,PathName,StartMode | Export-Csv -NoTypeInformation (Join-Path $CaseDir "processes\\drivers.csv")
}

function Collect-Persistence {
  Write-Log "Collecting persistence-related registry keys"
  $keys = @(
    "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run",
    "HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce",
    "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run",
    "HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce",
    "HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Winlogon",
    "HKLM:\System\CurrentControlSet\Services",
    "HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
    "HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Windows",
    "HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System"
  )
  foreach ($k in $keys) {
    try {
      $out = (Join-Path $CaseDir "persistence\$(($k -replace '[:\\\s]','_')).txt")
      reg.exe query $k /s | Out-File $out -Encoding UTF8
    } catch {}
  }
}

function Collect-EventLogs {
  Write-Log "Exporting event logs (last $EventDays days)"
  $since = (Get-Date).AddDays(-$EventDays)
  $eDir = Join-Path $CaseDir "eventlogs"
  $channels = @(
    "System","Application","Security",
    "Microsoft-Windows-PowerShell/Operational",
    "Microsoft-Windows-Sysmon/Operational",
    "Microsoft-Windows-Windows Defender/Operational"
  )
  foreach ($c in $channels) {
    try {
      wevtutil epl "$c" (Join-Path $eDir "$((($c -replace '[\\/]', '-'))).evtx") /q:"*[System[TimeCreated[timediff(@SystemTime) <= $(($EventDays*24*60*60*1000))]]]" | Out-Null
    } catch {
      # Fallback: full channel
      try { wevtutil epl "$c" (Join-Path $eDir "$((($c -replace '[\\/]', '-'))).evtx") | Out-Null } catch {}
    }
  }
}

function Collect-IIS {
  # If IIS present, copy current logs
  try {
    $iisDir = "$env:SystemDrive\inetpub\logs\LogFiles"
    if (Test-Path $iisDir) {
      Copy-Item -Path $iisDir -Destination (Join-Path $CaseDir "files\iis_logs") -Recurse -Force -ErrorAction SilentlyContinue
      Write-Log "Copied IIS logs"
    }
  } catch {}
}

function Collect-Misc {
  # Hosts file, tasks, recent files, prefetch dir listing, etc.
  Write-Log "Collecting misc artifacts"
  Get-ChildItem "$env:SystemRoot\Prefetch" -ErrorAction SilentlyContinue | Select-Object Name,Length,CreationTime,LastWriteTime | Export-Csv -NoTypeInformation (Join-Path $CaseDir "files\prefetch_listing.csv")
  Get-ChildItem "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup" -ErrorAction SilentlyContinue | Select Name,FullName,LastWriteTime | Export-Csv -NoTypeInformation (Join-Path $CaseDir "persistence\startup_folder_programdata.csv")
  Get-ChildItem "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup" -ErrorAction SilentlyContinue | Select Name,FullName,LastWriteTime | Export-Csv -NoTypeInformation (Join-Path $CaseDir "persistence\startup_folder_user.csv")
  Copy-Item "$env:SystemRoot\System32\drivers\etc\hosts" (Join-Path $CaseDir "files\hosts") -ErrorAction SilentlyContinue
  # WMI permanent event consumers
  try {
    Get-WmiObject -Namespace root\subscription -Class __EventFilter -ErrorAction Stop | Export-Csv -NoTypeInformation (Join-Path $CaseDir "persistence\wmi_event_filters.csv")
    Get-WmiObject -Namespace root\subscription -Class __EventConsumer -ErrorAction Stop | Export-Csv -NoTypeInformation (Join-Path $CaseDir "persistence\wmi_event_consumers.csv")
    Get-WmiObject -Namespace root\subscription -Class __FilterToConsumerBinding -ErrorAction Stop | Export-Csv -NoTypeInformation (Join-Path $CaseDir "persistence\wmi_bindings.csv")
  } catch {}
}

function Try-Sysinternals {
  # Optionally use Sysinternals TCPView/Autorunsc/Sigcheck if available in PATH
  Write-Log "Checking for optional Sysinternals tools"
  $which = { param($exe) (Get-Command $exe -ErrorAction SilentlyContinue) -ne $null }
  if (& $which "autorunsc.exe") {
    Write-Log "Running autorunsc"
    autorunsc.exe -accepteula -a * -ct -h -m -s -t -nobanner ^| Out-File (Join-Path $CaseDir "persistence\\autorunsc.txt")
  }
  if (& $which "sigcheck.exe") {
    Write-Log "Running sigcheck on common dirs"
    $targets = @("$env:SystemRoot\System32","$env:ProgramFiles","$env:ProgramFiles (x86)")
    foreach ($t in $targets) {
      if (Test-Path $t) {
        sigcheck.exe -accepteula -h -nobanner -u -e -s "$t" ^| Out-File (Join-Path $CaseDir "security\\sigcheck_$((Split-Path $t -Leaf)).txt")
      }
    }
  }
  if (& $which "tcpview.exe") {
    Write-Log "TCPView found, saving CSV"
    try { tcpview.exe -accepteula -c -n 5 -o (Join-Path $CaseDir "network\\tcpview.csv") } catch {}
  }
}

function Compress-Case {
  $zip = Join-Path $OutRoot ("$((Split-Path $CaseDir -Leaf)).zip")
  if (Test-Path $zip) { Remove-Item $zip -Force }
  Add-Type -AssemblyName System.IO.Compression.FileSystem
  [System.IO.Compression.ZipFile]::CreateFromDirectory($CaseDir, $zip)
  # Write sha256 manifest
  $manifest = Join-Path $OutRoot ("$((Split-Path $CaseDir -Leaf)).sha256")
  $hash = Get-FileHash -Path $zip -Algorithm SHA256
  "$($hash.Hash) *$($zip)" | Out-File $manifest -Encoding ASCII
  Write-Log "Zipped to $zip"
}

# MAIN
if (-not (Test-Admin)) {
  Write-Warning "Run this script as Administrator."
  exit 1
}

New-Item -ItemType Directory -Path $OutRoot -Force | Out-Null
New-CaseFolder
Collect-System
Collect-Network
Collect-Processes
Collect-Persistence
Collect-EventLogs
Collect-IIS
Collect-Misc
Try-Sysinternals
Compress-Case

Write-Log "Done."
if (-not $Quiet) { Write-Host "`nCollection finished. Output: $CaseDir" -ForegroundColor Cyan }
