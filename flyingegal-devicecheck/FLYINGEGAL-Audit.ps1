<#
  FLYINGEGAL DeviceCheck — Read-Only Hardware, Refurb & Security Collector
  100% Local • Zero Telemetry • Standard Microsoft CIM/WMI Cmdlets Only
#>
$ErrorActionPreference = 'SilentlyContinue'

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if ($isAdmin) {
  Write-Host "[OK] Running with Administrator privileges — full SMART SSD wear counters enabled." -ForegroundColor Green
} else {
  Write-Host "[WARN] Running without Administrator privileges — SMART SSD wear counters may be unavailable. Right-click Start-FLYINGEGAL.bat -> Run as Administrator for full telemetry." -ForegroundColor Yellow
}

$cs   = Get-CimInstance Win32_ComputerSystem
$bios = Get-CimInstance Win32_BIOS
$cpu  = Get-CimInstance Win32_Processor | Select-Object -First 1
$dimms = @(Get-CimInstance Win32_PhysicalMemory | ForEach-Object {
  [PSCustomObject]@{ CapacityGB = [math]::Round($_.Capacity / 1GB, 1); SpeedMHz = $_.Speed; Manufacturer = $_.Manufacturer }
})

# Storage with BusType (NVMe vs SATA) & SMART Health
$disks = @(Get-PhysicalDisk | ForEach-Object {
  $rel = $_ | Get-StorageReliabilityCounter
  [PSCustomObject]@{
    Model        = $_.FriendlyName
    MediaType    = $_.MediaType
    BusType      = [string]$_.BusType
    SizeGB       = [math]::Round($_.Size / 1GB, 0)
    HealthStatus = $_.HealthStatus
    WearPercent  = if ($null -ne $rel.Wear) { $rel.Wear } else { 0 }
    TempC        = $rel.Temperature
    ReadErrors   = $rel.ReadErrorsTotal
    WriteErrors  = $rel.WriteErrorsTotal
  }
})

# Battery Health (Design vs Full Charge mWh)
$batStatic = Get-CimInstance -Namespace root\wmi -ClassName BatteryStaticData | Select-Object -First 1
$batFull   = Get-CimInstance -Namespace root\wmi -ClassName BatteryFullChargedCapacity | Select-Object -First 1
$batCycle  = Get-CimInstance -Namespace root\wmi -ClassName BatteryCycleCount | Select-Object -First 1
$designCap = if ($batStatic) { $batStatic.DesignedCapacity } else { 0 }
$fullCap   = if ($batFull)   { $batFull.FullChargedCapacity } else { 0 }
$batPct    = if ($designCap -gt 0) { [math]::Round(($fullCap / $designCap) * 100, 1) } else { $null }

# Graphics & Safer PnP Problem Device Query
$gpu = Get-CimInstance Win32_VideoController | Select-Object -First 1
$pnpProblems = @(Get-PnpDevice | Where-Object { $_.Status -ne 'OK' -and $_.Status -ne 'Unknown' } | Select-Object FriendlyName, Status, InstanceId)

# Corporate MDM / Entra ID Join Check
$dsreg = dsregcmd /status | Out-String
$azureJoined = ($dsreg -match "AzureAdJoined\s*:\s*YES")
$domainJoined = ($dsreg -match "DomainJoined\s*:\s*YES")
$workplaceJoined = ($dsreg -match "WorkplaceJoined\s*:\s*YES")
$tenantName = if ($dsreg -match "WorkplaceTenantName\s*:\s*(.+)") { $matches[1].Trim() } else { $null }
$mdmUrl = if ($dsreg -match "WorkplaceMdmUrl\s*:\s*(.+)") { $matches[1].Trim() } else { $null }

# Anti-Theft / Remote Management Agents
$agentNames = @("rpcnet","rpcnetp","Absolute","IntuneManagementExtension","CSFalconService","Prey","TeamViewer")
$foundAgents = @(Get-Service | Where-Object { $agentNames -contains $_.Name -or $_.DisplayName -match "Absolute|Computrace|CrowdStrike|Intune|Prey|TeamViewer" } | Select-Object -ExpandProperty DisplayName)

# Windows Defender & Genuine OEM/Retail vs KMS Volume Check
$mp = Get-MpComputerStatus
$mpPref = Get-MpPreference
$lic = Get-CimInstance SoftwareLicensingProduct | Where-Object { $_.PartialProductKey -and $_.Name -like "*Windows*" } | Select-Object -First 1
$licChannel = if ($lic) { $lic.Description } else { "Unknown" }
$isKmsVolume = ($licChannel -match "KMS|VOLUME")

# Local Users & Administrators
$enabledUsers = @(Get-LocalUser | Where-Object { $_.Enabled } | Select-Object -ExpandProperty Name)
$adminMembers = @(Get-LocalGroupMember -Group "Administrators" | Select-Object -ExpandProperty Name)

$report = [PSCustomObject]@{
  schemaVersion = "1.1"
  collectedAt   = (Get-Date).ToString("o")
  ranAsAdmin    = $isAdmin
  system        = @{ manufacturer = $cs.Manufacturer; model = $cs.Model; serialNumber = $bios.SerialNumber; biosVersion = $bios.SMBIOSBIOSVersion; biosDate = if ($bios.ReleaseDate) { $bios.ReleaseDate.ToString("yyyy-MM-dd") } else { "Unknown" } }
  compute       = @{ cpu = $cpu.Name; cores = $cpu.NumberOfCores; threads = $cpu.NumberOfLogicalProcessors; ramTotalGB = [math]::Round($cs.TotalPhysicalMemory / 1GB, 1); dimms = $dimms; gpu = $gpu.Name; gpuDriver = $gpu.DriverVersion }
  storage       = $disks
  battery       = @{ designCapacityMWh = $designCap; fullChargeCapacityMWh = $fullCap; healthPercent = $batPct; cycleCount = if ($batCycle) { $batCycle.CycleCount } else { 0 } }
  mdm           = @{ azureAdJoined = $azureJoined; domainJoined = $domainJoined; workplaceJoined = $workplaceJoined; workplaceTenantName = $tenantName; workplaceMdmUrl = $mdmUrl; detectedAgents = $foundAgents }
  security      = @{ realTimeProtection = [bool]$mp.RealTimeProtectionEnabled; tamperProtection = [bool]$mp.IsTamperProtected; exclusions = @($mpPref.ExclusionPath); licenseStatus = if ($lic.LicenseStatus -eq 1) { "Licensed" } else { "Unlicensed" }; licenseChannel = $licChannel; isKmsVolume = [bool]$isKmsVolume; pnpProblemCount = $pnpProblems.Count; enabledUsers = $enabledUsers; adminMembers = $adminMembers }
}

$outPath = Join-Path $PSScriptRoot "flyingegal-audit.json"
$report | ConvertTo-Json -Depth 5 | Out-File -FilePath $outPath -Encoding UTF8
Write-Host "Audit exported to: $outPath (Admin SMART mode: $isAdmin)" -ForegroundColor Green