param([int]$Days = 1, [string]$Output = '.\\security-auth.csv')
# Read-only export; run only where you are authorised to inspect the Security log.
$ids = 4624, 4625, 4740
$events = Get-WinEvent -FilterHashtable @{ LogName='Security'; Id=$ids; StartTime=(Get-Date).AddDays(-$Days) }
$rows = foreach ($event in $events) {
  [xml]$xml = $event.ToXml()
  $data = @{}
  foreach ($item in $xml.Event.EventData.Data) {
    if ($item.Name) { $data[[string]$item.Name] = [string]$item.InnerText }
  }
  [pscustomobject]@{
    TimeCreated=$event.TimeCreated.ToString('o'); EventID=$event.Id
    TargetUserName=$data['TargetUserName']; IpAddress=$data['IpAddress']
    LogonType=$data['LogonType']; Status=$data['Status']; WorkstationName=$data['WorkstationName']
  }
}
$rows | Export-Csv -Path $Output -NoTypeInformation -Encoding UTF8
Write-Host "Exported $($rows.Count) events to $Output"
