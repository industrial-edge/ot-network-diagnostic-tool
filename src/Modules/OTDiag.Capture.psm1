#Requires -Version 5.1
Set-StrictMode -Version 2.0

# OTDiag.Capture.psm1
# Pktmon capture lifecycle: filter setup, start/stop, drop-counter snapshots,
# and ETL -> PCAP conversion. Depends on OTDiag.Common.psm1 being imported first.

function Test-EtwProvider {
    param([Parameter(Mandatory)][string]$ProviderName)
    $provider = logman query providers 2>$null | Select-String -Pattern ([regex]::Escape($ProviderName))
    return [bool]$provider
}

function Reset-PktmonState {
    [CmdletBinding()]
    param()
    & pktmon.exe stop 2>$null | Out-Null
    & pktmon.exe filter remove 2>$null | Out-Null
}

function Add-PktmonFilterSafe {
    param([Parameter(Mandatory)][string[]]$Arguments)
    $output = & pktmon.exe filter add @Arguments 2>&1
    if ($LASTEXITCODE -ne 0) {
        Write-Status -Label "Pktmon Filter" -Value "Failed to add filter ($($Arguments -join ' ')): $output" -Level "WARN"
        return $false
    }
    return $true
}

function Start-PktmonDeepCapture {
    param(
        [Parameter(Mandatory)][string]$OutputEtlPath,
        [int]$VmIfIndex,
        [int]$PhysicalIfIndex,
        [int]$TargetPort
    )
    Reset-PktmonState

    $filtersAdded = 0
    if ($PhysicalIfIndex) { if (Add-PktmonFilterSafe -Arguments @("-i", "$PhysicalIfIndex")) { $filtersAdded++ } }
    if ($VmIfIndex -and $VmIfIndex -ne $PhysicalIfIndex) { if (Add-PktmonFilterSafe -Arguments @("-i", "$VmIfIndex")) { $filtersAdded++ } }
    if ($TargetPort) { Add-PktmonFilterSafe -Arguments @("-p", "$TargetPort") | Out-Null }

    if ($filtersAdded -eq 0) {
        Write-Status -Label "Pktmon" -Value "No interface filters were added - capturing on all interfaces" -Level "WARN"
    }

    $dir = Split-Path -Path $OutputEtlPath -Parent
    if ($dir -and -not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }

    & pktmon.exe start --etw -f $OutputEtlPath -m real-time 2>&1 | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "pktmon start failed (exit code $LASTEXITCODE)." }
    Write-Status -Label "Pktmon" -Value "Capture started -> $OutputEtlPath" -Level "PASS"
}

function Get-PktmonDropSnapshot {
    [CmdletBinding()]
    param()
    $raw = & pktmon.exe stats 2>$null
    $drops = 0
    foreach ($line in $raw) {
        if ($line -match 'Drop\w*\s*[:=]?\s*(\d+)') { $drops += [int]$Matches[1] }
    }
    [PSCustomObject]@{
        Timestamp = [DateTime]::UtcNow
        DropCount = $drops
        Raw       = ($raw -join "`n")
    }
}

function Save-PktmonDropText {
    param([Parameter(Mandatory)]$Snapshot, [Parameter(Mandatory)][string]$Path)
    $Snapshot.Raw | Out-File -FilePath $Path -Encoding UTF8
}

function Stop-PktmonCaptureAndConvert {
    param(
        [Parameter(Mandatory)][string]$EtlPath,
        [Parameter(Mandatory)][string]$PcapPath
    )
    & pktmon.exe stop 2>&1 | Out-Null
    if (-not (Test-Path $EtlPath)) {
        throw "Expected capture file not found: $EtlPath"
    }
    & pktmon.exe etl2pcap $EtlPath -o $PcapPath 2>&1 | Out-Null
    if (-not (Test-Path $PcapPath)) {
        throw "pktmon etl2pcap did not produce: $PcapPath"
    }
    Write-Status -Label "Pktmon" -Value "Capture converted -> $PcapPath" -Level "PASS"
    return $PcapPath
}
