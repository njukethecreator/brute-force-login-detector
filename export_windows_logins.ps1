# Export failed (4625) and successful (4624) Windows logons to CSV for detector.py
# Run in PowerShell AS ADMINISTRATOR:
#   powershell -ExecutionPolicy Bypass -File .\export_windows_logins.ps1

$events = Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4624, 4625 } -MaxEvents 5000 -ErrorAction Stop

$rows = foreach ($e in $events) {
    $xml = [xml]$e.ToXml()
    $data = @{}
    foreach ($d in $xml.Event.EventData.Data) { $data[$d.Name] = $d.'#text' }

    # Skip machine/service accounts (end in $) and system logon types to cut noise
    if ($data['TargetUserName'] -like '*$' -or $data['LogonType'] -in '0', '5') { continue }

    [pscustomobject]@{
        TimeCreated    = $e.TimeCreated.ToString('s')
        Id             = $e.Id
        TargetUserName = $data['TargetUserName']
        IpAddress      = $data['IpAddress']
        LogonType      = $data['LogonType']
    }
}

$rows | Export-Csv -Path .\windows_logins.csv -NoTypeInformation
Write-Host "Saved $($rows.Count) logon events to windows_logins.csv"
