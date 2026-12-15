param([string]$OutputPath = ".\\firewall-rules.csv")
$ErrorActionPreference = "Stop"
$rows = foreach ($rule in Get-NetFirewallRule -PolicyStore ActiveStore) {
  $addr=$rule | Get-NetFirewallAddressFilter
  $port=$rule | Get-NetFirewallPortFilter
  $app=$rule | Get-NetFirewallApplicationFilter
  $svc=$rule | Get-NetFirewallServiceFilter
  [pscustomobject]@{
    Name=$rule.Name; DisplayName=$rule.DisplayName; Enabled=[string]$rule.Enabled
    Direction=[string]$rule.Direction; Action=[string]$rule.Action; Profile=[string]$rule.Profile
    LocalAddress=(@($addr.LocalAddress) -join ","); RemoteAddress=(@($addr.RemoteAddress) -join ",")
    Protocol=[string]$port.Protocol; LocalPort=(@($port.LocalPort) -join ","); RemotePort=(@($port.RemotePort) -join ",")
    Program=[string]$app.Program; Service=[string]$svc.Service
  }
}
$rows | Export-Csv -NoTypeInformation -Encoding UTF8 -Path $OutputPath
Write-Host "Exported $($rows.Count) firewall rules to $OutputPath"
