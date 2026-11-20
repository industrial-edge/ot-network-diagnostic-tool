#Requires -Version 5.1
Set-StrictMode -Version 2.0

# OTDiag.PcapAnalysis.psm1
# Post-capture analysis via tshark: TCP handshake/retransmit/reset verdicts,
# ARP reachability, and OPC UA / S7 application-layer gap detection.
# Depends on OTDiag.Common.psm1 being imported first.

function Find-TShark {
    $cmd = Get-Command tshark.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    foreach ($root in @($env:ProgramFiles, ${env:ProgramFiles(x86)})) {
        if (-not $root) { continue }
        $candidate = Join-Path $root "Wireshark\tshark.exe"
        if (Test-Path $candidate) { return $candidate }
    }
    return $null
}

function Invoke-WirePcapAnalysis {
    param(
        [Parameter(Mandatory)][string]$TSharkPath,
        [Parameter(Mandatory)][string]$PcapPath,
        [Parameter(Mandatory)][string]$TargetAddress,
        [Parameter(Mandatory)][int]$TargetPort
    )
    $filter = "ip.addr==$TargetAddress && tcp.port==$TargetPort"
    $lines = & $TSharkPath -r $PcapPath -Y $filter -T fields `
        -e frame.time_relative -e tcp.flags -e tcp.analysis.retransmission -e tcp.analysis.zero_window 2>$null

    $synCount = 0; $synAckCount = 0; $rstCount = 0; $retransCount = 0; $zeroWindowCount = 0; $totalPackets = 0
    foreach ($line in $lines) {
        if (-not $line) { continue }
        $totalPackets++
        $cols = $line -split "`t"
        $flags = $cols[1]
        if ($flags -match '0x0*02$') { $synCount++ }
        if ($flags -match '0x0*12$') { $synAckCount++ }
        if ($flags -match '0x0*04') { $rstCount++ }
        if ($cols.Count -gt 2 -and $cols[2]) { $retransCount++ }
        if ($cols.Count -gt 3 -and $cols[3]) { $zeroWindowCount++ }
    }

    $verdict =
        if ($totalPackets -eq 0) { "TargetSilent" }
        elseif ($synCount -gt 0 -and $synAckCount -eq 0) { "TargetSilent" }
        elseif ($rstCount -gt 0) { "TargetPortClosedOrReset" }
        elseif ($retransCount -gt 3) { "PayloadBlackholeOrLoss" }
        else { "Normal" }

    [PSCustomObject]@{
        TotalPackets    = $totalPackets
        SynCount        = $synCount
        SynAckCount     = $synAckCount
        ResetCount      = $rstCount
        RetransmitCount = $retransCount
        ZeroWindowCount = $zeroWindowCount
        Verdict         = $verdict
    }
}

function Invoke-ArpPcapAnalysis {
    param(
        [Parameter(Mandatory)][string]$TSharkPath,
        [Parameter(Mandatory)][string]$PcapPath,
        [Parameter(Mandatory)][string]$TargetAddress
    )
    $filter = "arp && arp.dst.proto_ipv4==$TargetAddress"
    $lines = & $TSharkPath -r $PcapPath -Y $filter -T fields -e arp.opcode 2>$null

    $requestCount = 0; $replyCount = 0
    foreach ($line in $lines) {
        if (-not $line) { continue }
        if ($line.Trim() -eq "1") { $requestCount++ }
        if ($line.Trim() -eq "2") { $replyCount++ }
    }

    $verdict =
        if ($requestCount -eq 0) { "NoArpTraffic" }
        elseif ($replyCount -eq 0) { "TargetL2Unreachable" }
        else { "Normal" }

    [PSCustomObject]@{
        RequestCount = $requestCount
        ReplyCount   = $replyCount
        Verdict      = $verdict
    }
}

function Invoke-OpcUaPcapAnalysis {
    param(
        [Parameter(Mandatory)][string]$TSharkPath,
        [Parameter(Mandatory)][string]$PcapPath,
        [Parameter(Mandatory)][string]$TargetAddress,
        [int]$TargetPort = 4840,
        [double]$GapThresholdSeconds = 5.0
    )
    $filter = "opcua && ip.addr==$TargetAddress && tcp.port==$TargetPort"
    $lines = & $TSharkPath -r $PcapPath -Y $filter -T fields -e frame.time_relative -e opcua.StatusCode 2>$null

    $timestamps = @()
    $faultCodes = @()
    foreach ($line in $lines) {
        if (-not $line) { continue }
        $cols = $line -split "`t"
        if ($cols[0]) { $timestamps += [double]$cols[0] }
        if ($cols.Count -gt 1 -and $cols[1] -and $cols[1] -notmatch '^(0x)?0+$') { $faultCodes += $cols[1] }
    }

    $maxGap = 0.0
    for ($i = 1; $i -lt $timestamps.Count; $i++) {
        $gap = $timestamps[$i] - $timestamps[$i - 1]
        if ($gap -gt $maxGap) { $maxGap = $gap }
    }

    $verdict = "NoOpcUaTraffic"
    if ($timestamps.Count -gt 0) {
        $verdict = "Normal"
        if ($faultCodes.Count -gt 0) { $verdict = "ServiceFaultStatusCodes" }
        elseif ($maxGap -gt $GapThresholdSeconds) { $verdict = "PublishGapDetected" }
    }

    [PSCustomObject]@{
        MessageCount     = $timestamps.Count
        MaxGapSeconds    = [Math]::Round($maxGap, 2)
        FaultStatusCodes = @($faultCodes | Select-Object -Unique)
        Verdict          = $verdict
    }
}

function Invoke-S7PcapAnalysis {
    param(
        [Parameter(Mandatory)][string]$TSharkPath,
        [Parameter(Mandatory)][string]$PcapPath,
        [Parameter(Mandatory)][string]$TargetAddress,
        [int]$TargetPort = 102,
        [double]$GapThresholdSeconds = 5.0
    )
    $filter = "s7comm && ip.addr==$TargetAddress && tcp.port==$TargetPort"
    $lines = & $TSharkPath -r $PcapPath -Y $filter -T fields -e frame.time_relative -e s7comm.data.returncode 2>$null

    $timestamps = @()
    $errorCount = 0
    foreach ($line in $lines) {
        if (-not $line) { continue }
        $cols = $line -split "`t"
        if ($cols[0]) { $timestamps += [double]$cols[0] }
        if ($cols.Count -gt 1 -and $cols[1] -and $cols[1] -notin @("0xff", "255", "")) { $errorCount++ }
    }

    $maxGap = 0.0
    for ($i = 1; $i -lt $timestamps.Count; $i++) {
        $gap = $timestamps[$i] - $timestamps[$i - 1]
        if ($gap -gt $maxGap) { $maxGap = $gap }
    }

    $verdict = "NoS7Traffic"
    if ($timestamps.Count -gt 0) {
        $verdict = "Normal"
        if ($errorCount -gt 0) { $verdict = "InvalidItemAddressErrors" }
        elseif ($maxGap -gt $GapThresholdSeconds) { $verdict = "ReadVarGapDetected" }
    }

    [PSCustomObject]@{
        MessageCount  = $timestamps.Count
        MaxGapSeconds = [Math]::Round($maxGap, 2)
        ErrorCount    = $errorCount
        Verdict       = $verdict
    }
}

function Get-OtPcapAssessment {
    param(
        [Parameter(Mandatory)]$WireAnalysis,
        [Parameter(Mandatory)]$ArpAnalysis,
        $ProtocolAnalysis
    )
    if ($ArpAnalysis.Verdict -eq "TargetL2Unreachable") {
        return [PSCustomObject]@{ FaultDomain = "endpoint-network-path"; Reason = "Target did not answer ARP requests (Layer 2 unreachable)"; Confidence = "High" }
    }
    if ($WireAnalysis.Verdict -eq "TargetSilent") {
        return [PSCustomObject]@{ FaultDomain = "endpoint-network-path"; Reason = "TCP SYN sent but no SYN-ACK observed"; Confidence = "High" }
    }
    if ($WireAnalysis.Verdict -eq "TargetPortClosedOrReset") {
        return [PSCustomObject]@{ FaultDomain = "endpoint-service"; Reason = "TCP reset observed - service on target port is down or refusing connections"; Confidence = "High" }
    }
    if ($WireAnalysis.Verdict -eq "PayloadBlackholeOrLoss") {
        return [PSCustomObject]@{ FaultDomain = "common-mode-path"; Reason = "Repeated TCP retransmissions without recovery"; Confidence = "Medium" }
    }
    if ($ProtocolAnalysis -and $ProtocolAnalysis.Verdict -like "*Gap*") {
        return [PSCustomObject]@{ FaultDomain = "opcua-session"; Reason = "Application-layer response gap detected ($($ProtocolAnalysis.Verdict))"; Confidence = "Medium" }
    }
    if ($ProtocolAnalysis -and $ProtocolAnalysis.Verdict -match "Fault|Error") {
        return [PSCustomObject]@{ FaultDomain = "opcua-session"; Reason = "Application-layer fault status/return codes observed"; Confidence = "Medium" }
    }
    [PSCustomObject]@{ FaultDomain = "none"; Reason = "No fault signatures observed in the capture"; Confidence = "Low" }
}
