# Read-only Windows endpoint snapshot collector.
# Run in an elevated PowerShell session for the most complete results.
$ErrorActionPreference = "Stop"

function Get-RegistryDword([string]$Path, [string]$Name, [bool]$DefaultValue) {
    try {
        $item = Get-ItemProperty -Path $Path -Name $Name -ErrorAction Stop
        return ([int]$item.$Name -ne 0)
    } catch { return $DefaultValue }
}
function Get-FirewallState([string]$Profile) {
    try {
        $p = Get-NetFirewallProfile -Profile $Profile -ErrorAction Stop
        return [bool]$p.Enabled
    } catch { return $null }
}

$smb1 = $null
try {
    $feature = Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -ErrorAction Stop
    if ($feature.State -eq "Enabled") { $smb1 = $true }
    elseif ($feature.State -eq "Disabled") { $smb1 = $false }
} catch {}

# Windows enables LLMNR by default when this policy value is absent.
$llmnr = Get-RegistryDword "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient" "EnableMulticast" $true

$rdpNla = $null
try {
    $rdp = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" -Name UserAuthentication -ErrorAction Stop
    $rdpNla = ([int]$rdp.UserAuthentication -eq 1)
} catch {}

$uac = $null
try {
    $uacValue = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -Name EnableLUA -ErrorAction Stop
    $uac = ([int]$uacValue.EnableLUA -eq 1)
} catch {}

$defender = $null
try { $defender = [bool](Get-MpComputerStatus -ErrorAction Stop).RealTimeProtectionEnabled } catch {}

$snapshot = [ordered]@{
    computer_name = $env:COMPUTERNAME
    collected_at = (Get-Date).ToUniversalTime().ToString("o")
    checks = [ordered]@{
        smb1_enabled = $smb1
        llmnr_enabled = $llmnr
        rdp_nla_enabled = $rdpNla
        uac_enabled = $uac
        defender_realtime_enabled = $defender
        firewall_domain_enabled = (Get-FirewallState "Domain")
        firewall_private_enabled = (Get-FirewallState "Private")
        firewall_public_enabled = (Get-FirewallState "Public")
    }
}
$snapshot | ConvertTo-Json -Depth 5
