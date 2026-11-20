#Requires -Version 5.1
Set-StrictMode -Version 2.0

# OTDiag.Common.psm1
# Console output, error formatting, IP/subnet helpers, prompts, and JSON helpers
# shared by every other OTDiag module.

function Write-Rule {
    param([string]$Char = "-", [int]$Width = 78)
    Write-Host ($Char * $Width)
}

function Write-Title {
    param([Parameter(Mandatory)][string]$Text)
    Write-Rule -Char "="
    Write-Host $Text -ForegroundColor Cyan
    Write-Rule -Char "="
}

function Write-Section {
    param([Parameter(Mandatory)][string]$Text)
    Write-Host ""
    Write-Host ">> $Text" -ForegroundColor Yellow
    Write-Rule -Char "-"
}

function Write-Status {
    param(
        [Parameter(Mandatory)][string]$Label,
        [Parameter(Mandatory)][string]$Value,
        [ValidateSet("PASS", "WARN", "FAIL", "INFO")]
        [string]$Level = "INFO"
    )
    $color = switch ($Level) {
        "PASS" { "Green" }
        "INFO" { "Gray" }
        "WARN" { "Yellow" }
        "FAIL" { "Red" }
        default { "White" }
    }
    Write-Host ("[{0,-8}] {1,-32} {2}" -f $Level, $Label, $Value) -ForegroundColor $color
}

function Get-ErrorDetail {
    param([Parameter(Mandatory)][System.Management.Automation.ErrorRecord]$ErrorRecord)
    [PSCustomObject]@{
        Message    = $ErrorRecord.Exception.Message
        Category   = $ErrorRecord.CategoryInfo.Category.ToString()
        ScriptLine = $ErrorRecord.InvocationInfo.ScriptLineNumber
        Command    = $ErrorRecord.InvocationInfo.MyCommand
    }
}

function Confirm-Yes {
    param([Parameter(Mandatory)][string]$Prompt)
    $answer = Read-Host "$Prompt [y/N]"
    return ($answer -match '^(y|yes)$')
}

function Confirm-No {
    param([Parameter(Mandatory)][string]$Prompt)
    $answer = Read-Host "$Prompt [Y/n]"
    return ($answer -match '^(n|no)$')
}

function Test-IPv4 {
    param([Parameter(Mandatory)][string]$Address)
    $parsed = $null
    if (-not [System.Net.IPAddress]::TryParse($Address, [ref]$parsed)) { return $false }
    return ($parsed.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork)
}

function ConvertTo-UInt32FromIPv4 {
    param([Parameter(Mandatory)][string]$Address)
    $bytes = ([System.Net.IPAddress]$Address).GetAddressBytes()
    if ([System.BitConverter]::IsLittleEndian) { [Array]::Reverse($bytes) }
    return [System.BitConverter]::ToUInt32($bytes, 0)
}

function Test-SameIPv4Subnet {
    param(
        [Parameter(Mandatory)][string]$AddressA,
        [Parameter(Mandatory)][string]$AddressB,
        [Parameter(Mandatory)][int]$PrefixLength
    )
    if ($PrefixLength -lt 0 -or $PrefixLength -gt 32) { throw "PrefixLength must be between 0 and 32." }
    $maskBits = if ($PrefixLength -eq 0) { 0 } else { [uint32]::MaxValue -shl (32 - $PrefixLength) }
    $a = ConvertTo-UInt32FromIPv4 -Address $AddressA
    $b = ConvertTo-UInt32FromIPv4 -Address $AddressB
    return (($a -band $maskBits) -eq ($b -band $maskBits))
}

function Get-OtSubnetValidation {
    param(
        [Parameter(Mandatory)][string]$LocalAddress,
        [Parameter(Mandatory)][string]$TargetAddress,
        [Parameter(Mandatory)][int]$PrefixLength
    )
    $sameSubnet = Test-SameIPv4Subnet -AddressA $LocalAddress -AddressB $TargetAddress -PrefixLength $PrefixLength
    [PSCustomObject]@{
        LocalAddress  = $LocalAddress
        TargetAddress = $TargetAddress
        PrefixLength  = $PrefixLength
        SameSubnet    = $sameSubnet
        PathType      = if ($sameSubnet) { "Direct (L2)" } else { "Routed (L3)" }
    }
}

function Read-IPv4 {
    param(
        [Parameter(Mandatory)][string]$Prompt,
        [string]$Default
    )
    while ($true) {
        $promptText = if ($Default) { "$Prompt [$Default]" } else { $Prompt }
        $value = Read-Host $promptText
        if ([string]::IsNullOrWhiteSpace($value) -and $Default) { return $Default }
        if (Test-IPv4 -Address $value) { return $value }
        Write-Status -Label "Input" -Value "'$value' is not a valid IPv4 address" -Level "WARN"
    }
}

function Select-One {
    param(
        [Parameter(Mandatory)][string]$Title,
        [Parameter(Mandatory)][array]$Items,
        [Parameter(Mandatory)][scriptblock]$DisplayScript
    )
    if ($Items.Count -eq 1) { return $Items[0] }
    Write-Section $Title
    for ($i = 0; $i -lt $Items.Count; $i++) {
        $display = & $DisplayScript $Items[$i]
        Write-Host ("  [{0}] {1}" -f ($i + 1), $display)
    }
    while ($true) {
        $choice = Read-Host "Select 1-$($Items.Count)"
        $index = 0
        if ([int]::TryParse($choice, [ref]$index) -and $index -ge 1 -and $index -le $Items.Count) {
            return $Items[$index - 1]
        }
        Write-Status -Label "Input" -Value "Enter a number between 1 and $($Items.Count)" -Level "WARN"
    }
}

function ConvertTo-NormalizedMac {
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Mac)
    if ([string]::IsNullOrWhiteSpace($Mac)) { return "" }
    return ($Mac -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
}

function Get-IPv4List {
    param([Parameter(Mandatory)][AllowEmptyCollection()][array]$Addresses)
    return @($Addresses | Where-Object { $_ -and (Test-IPv4 -Address $_) })
}

function Get-ObjectHash {
    param([Parameter(Mandatory)]$InputObject)
    $json = $InputObject | ConvertTo-Json -Depth 8 -Compress
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $bytes = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($json))
        return -join ($bytes | ForEach-Object { $_.ToString("x2") })
    }
    finally { $sha.Dispose() }
}

function Save-Json {
    param(
        [Parameter(Mandatory)]$InputObject,
        [Parameter(Mandatory)][string]$Path,
        [int]$Depth = 12
    )
    $dir = Split-Path -Path $Path -Parent
    if ($dir -and -not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    $InputObject | ConvertTo-Json -Depth $Depth | Set-Content -Path $Path -Encoding UTF8
}

function Get-VerdictStatus {
    param([Parameter(Mandatory)][string]$Verdict)
    switch -Regex ($Verdict) {
        '^Normal$'                                              { return "PASS" }
        'Silent|ClosedOrReset|L2Unreachable|Fault|Invalid|GapDetected' { return "FAIL" }
        default                                                  { return "WARN" }
    }
}

function Get-RemediationHint {
    param([Parameter(Mandatory)][string]$Verdict)
    switch ($Verdict) {
        "TargetSilent"             { return "No response to SYN. Verify the device is powered on, the IP is correct, and nothing on the device blocks the port." }
        "TargetPortClosedOrReset"  { return "Target sent RST. Confirm the OPC UA/S7 service is running and listening on the expected port." }
        "PayloadBlackholeOrLoss"   { return "Repeated retransmissions. Check for a lossy link, duplex mismatch, or congested switch port." }
        "TargetL2Unreachable"      { return "Target did not answer ARP. Check the device, cable, and switch port on its segment." }
        "NoArpTraffic"             { return "No ARP traffic seen for the target. Confirm the target IP is correct and reachable on this path." }
        "NoOpcUaTraffic"           { return "No OPC UA traffic captured. Confirm the connector is actually attempting to communicate during the capture window." }
        "NoS7Traffic"              { return "No S7 traffic captured. Confirm the connector is actually attempting to communicate during the capture window." }
        "PublishGapDetected"       { return "OPC UA Publish responses stalled. Check session/subscription health and server load." }
        "ReadVarGapDetected"       { return "S7 ReadVar responses stalled. Check PLC CPU load, session limits, and cabling." }
        "ServiceFaultStatusCodes"  { return "OPC UA returned fault status codes. Check NodeIds, permissions, and server configuration." }
        "InvalidItemAddressErrors" { return "S7 returned invalid item address errors. Check DB/address mapping in the connector configuration." }
        default                    { return "" }
    }
}

function New-CheckResult {
    param(
        [Parameter(Mandatory)][string]$Check,
        [Parameter(Mandatory)][ValidateSet("PASS", "WARN", "FAIL")][string]$Status,
        [Parameter(Mandatory)][AllowEmptyString()][string]$Detail,
        [AllowEmptyString()][string]$Remediation = ""
    )
    [PSCustomObject]@{
        Check       = $Check
        Status      = $Status
        Detail      = $Detail
        Remediation = if ($Status -eq "PASS") { "" } else { $Remediation }
    }
}

function Add-CheckResult {
    # Records a check result and, for WARN/FAIL, immediately prints a short
    # "-> Suggestion:" line to the console so the remediation is visible
    # right where the failure happened (not just at the end in the CSV).
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$List,
        [Parameter(Mandatory)][string]$Check,
        [Parameter(Mandatory)][ValidateSet("PASS", "WARN", "FAIL")][string]$Status,
        [Parameter(Mandatory)][AllowEmptyString()][string]$Detail,
        [AllowEmptyString()][string]$Remediation = ""
    )
    $result = New-CheckResult -Check $Check -Status $Status -Detail $Detail -Remediation $Remediation
    $List.Add($result)
    if ($Status -ne "PASS" -and $result.Remediation) {
        $color = if ($Status -eq "FAIL") { "Red" } else { "Yellow" }
        Write-Host ("           -> Suggestion: {0}" -f $result.Remediation) -ForegroundColor $color
    }
    return $result
}

function Export-CheckResultsCsv {
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][array]$Results,
        [Parameter(Mandatory)][string]$Path
    )
    $dir = Split-Path -Path $Path -Parent
    if ($dir -and -not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    $Results | Select-Object Check, Status, Detail, Remediation | Export-Csv -Path $Path -NoTypeInformation -Encoding UTF8
}

function Write-CheckSummary {
    param([Parameter(Mandatory)][AllowEmptyCollection()][array]$Results)
    Write-Title "DIAGNOSTIC REPORT SUMMARY"
    $Results | Select-Object Check, Status, Detail | Format-Table -AutoSize -Wrap | Out-String | Write-Host

    $passCount = @($Results | Where-Object { $_.Status -eq "PASS" }).Count
    $warnCount = @($Results | Where-Object { $_.Status -eq "WARN" }).Count
    $failCount = @($Results | Where-Object { $_.Status -eq "FAIL" }).Count

    Write-Host ""
    Write-Host ("  Total Checks : {0}" -f $Results.Count) -ForegroundColor Cyan
    Write-Host ("  Passed       : {0}" -f $passCount) -ForegroundColor Green
    Write-Host ("  Warnings     : {0}" -f $warnCount) -ForegroundColor Yellow
    Write-Host ("  Failed       : {0}" -f $failCount) -ForegroundColor Red
    Write-Host ""
}

function Get-Percentile {
    param(
        [Parameter(Mandatory)][double[]]$Values,
        [Parameter(Mandatory)][double]$Percentile
    )
    if (-not $Values -or $Values.Count -eq 0) { return $null }
    $sorted = $Values | Sort-Object
    $rank = [Math]::Ceiling(($Percentile / 100) * $sorted.Count) - 1
    if ($rank -lt 0) { $rank = 0 }
    if ($rank -ge $sorted.Count) { $rank = $sorted.Count - 1 }
    return $sorted[$rank]
}
