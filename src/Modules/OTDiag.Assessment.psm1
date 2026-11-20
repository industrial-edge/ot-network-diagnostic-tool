#Requires -Version 5.1
Set-StrictMode -Version 2.0

# OTDiag.Assessment.psm1
# Combines topology drift, link status, Pktmon drop evidence, and packet-capture
# verdicts into a single prioritized fault-domain assessment, plus the final
# run summary object that gets written to summary.json.
# Depends on OTDiag.Common.psm1 being imported first.

function Invoke-PktmonCrossComponentAnalysis {
    param(
        [Parameter(Mandatory)]$BeforeSnapshot,
        [Parameter(Mandatory)]$AfterSnapshot
    )
    $delta = $AfterSnapshot.DropCount - $BeforeSnapshot.DropCount
    [PSCustomObject]@{
        DropDelta     = $delta
        DropsObserved = ($delta -gt 0)
    }
}

function Get-FinalAssessment {
    param(
        [Parameter(Mandatory)]$TopologyHealth,
        [Parameter(Mandatory)][string]$PhysicalLinkStatus,
        [Parameter(Mandatory)]$PktmonCrossComponent,
        [Parameter(Mandatory)]$PacketAssessment
    )
    if (-not $TopologyHealth.Healthy) {
        return [PSCustomObject]@{
            FaultDomain = "hyper-v-link"
            Confidence  = "High"
            NextAction  = "Investigate Hyper-V topology drift: $($TopologyHealth.DriftList -join '; ')"
        }
    }
    if ($PhysicalLinkStatus -ne "Up") {
        return [PSCustomObject]@{
            FaultDomain = "hyper-v-link"
            Confidence  = "High"
            NextAction  = "Physical adapter link status is '$PhysicalLinkStatus'. Check cabling, switch port, and NIC driver."
        }
    }
    if ($PacketAssessment.FaultDomain -ne "none") {
        return [PSCustomObject]@{
            FaultDomain = $PacketAssessment.FaultDomain
            Confidence  = $PacketAssessment.Confidence
            NextAction  = $PacketAssessment.Reason
        }
    }
    if ($PktmonCrossComponent.DropsObserved) {
        return [PSCustomObject]@{
            FaultDomain = "common-mode-path"
            Confidence  = "Medium"
            NextAction  = "Pktmon recorded $($PktmonCrossComponent.DropDelta) additional dropped packet(s) during the capture window. Check NDIS/vSwitch filters and driver logs."
        }
    }
    [PSCustomObject]@{
        FaultDomain = "none"
        Confidence  = "Low"
        NextAction  = "No fault signature detected. Path, topology, and capture evidence all look healthy."
    }
}

function New-RunSummary {
    param(
        [Parameter(Mandatory)][string]$RunId,
        [Parameter(Mandatory)][string]$TargetAddress,
        [Parameter(Mandatory)][string]$Protocol,
        [Parameter(Mandatory)][int]$TargetPort,
        [Parameter(Mandatory)]$Topology,
        [Parameter(Mandatory)]$SubnetValidation,
        [Parameter(Mandatory)]$ArpAnalysis,
        [Parameter(Mandatory)]$WireAnalysis,
        $ProtocolAnalysis,
        [Parameter(Mandatory)]$PktmonCrossComponent,
        [Parameter(Mandatory)]$FinalAssessment,
        [Parameter(Mandatory)][string]$PcapPath
    )
    [PSCustomObject]@{
        RunId            = $RunId
        GeneratedUtc      = [DateTime]::UtcNow.ToString("o")
        Target           = [PSCustomObject]@{ Address = $TargetAddress; Protocol = $Protocol; Port = $TargetPort }
        Topology         = [PSCustomObject]@{
            VmName          = $Topology.VM.Name
            SwitchName      = $Topology.VMSwitch.Name
            SwitchType      = $Topology.VMSwitch.SwitchType
            PhysicalAdapter = if ($Topology.PhysicalAdapter) { $Topology.PhysicalAdapter.Name } else { $null }
        }
        SubnetValidation = $SubnetValidation
        ArpAnalysis      = $ArpAnalysis
        WireAnalysis     = $WireAnalysis
        ProtocolAnalysis = $ProtocolAnalysis
        PktmonDrops      = $PktmonCrossComponent
        Assessment       = $FinalAssessment
        CapturePath      = $PcapPath
    }
}
