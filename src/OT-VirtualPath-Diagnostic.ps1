#Requires -Version 5.1
<#
.SYNOPSIS
    OT Virtual Path Diagnostic - modular edition.

.DESCRIPTION
    Diagnoses the network path between a Hyper-V hosted OT connector/gateway VM
    and a target OPC UA or S7 endpoint. Resolves the Hyper-V VM -> vSwitch ->
    physical-adapter path, runs pre-capture health checks, captures traffic with
    Pktmon, and produces a fault-domain assessment from the capture plus host
    evidence.

.PARAMETER OfflinePcap
    Path to an existing .pcapng file to analyze instead of running a live capture.

.PARAMETER OfflineTargetAddress
    Target IPv4 address to analyze when using -OfflinePcap.

.PARAMETER OfflineProtocol
    Application protocol to analyze when using -OfflinePcap. One of OPCUA, S7.

.PARAMETER OfflinePort
    Target TCP port to analyze when using -OfflinePcap.

.PARAMETER SkipElevationCheck
    Skip the administrator elevation check (used internally after relaunch).
#>
[CmdletBinding()]
param(
    [string]$OfflinePcap,
    [string]$OfflineTargetAddress,
    [ValidateSet("OPCUA", "S7")]
    [string]$OfflineProtocol,
    [int]$OfflinePort,
    [switch]$SkipElevationCheck
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = "Stop"

$OutputDirectory = Join-Path $PSScriptRoot "runs"

$ModuleRoot = Join-Path $PSScriptRoot "Modules"
foreach ($module in @("OTDiag.Common", "OTDiag.Topology", "OTDiag.NetworkChecks", "OTDiag.Capture", "OTDiag.PcapAnalysis", "OTDiag.Assessment")) {
    Import-Module (Join-Path $ModuleRoot "$module.psm1") -Force
}

function Test-IsAdministrator {
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object System.Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Invoke-OfflineAnalysis {
    param(
        [Parameter(Mandatory)][string]$PcapPath,
        [Parameter(Mandatory)][string]$TargetAddress,
        [Parameter(Mandatory)][string]$Protocol,
        [Parameter(Mandatory)][int]$Port
    )
    Write-Title "OT Virtual Path Diagnostic - Offline PCAP Analysis"

    $checkResults = [System.Collections.Generic.List[object]]::new()
    $timestamp = Get-Date -Format "yyyyMMdd-HHmmss"
    $summaryPath = Join-Path $OutputDirectory ("offline-summary-{0}.json" -f $timestamp)
    $csvPath = Join-Path $PSScriptRoot ("DiagnosticReport-{0}.csv" -f $timestamp)
    $assessment = [PSCustomObject]@{ FaultDomain = "unknown"; Confidence = "Low"; Reason = "Analysis did not complete far enough to produce an assessment." }

    try {
        if (-not (Test-Path $PcapPath)) {
            Write-Status -Label "PCAP File" -Value "Not found: $PcapPath" -Level "FAIL"
            Add-CheckResult -List $checkResults -Check "PCAP File" -Status "FAIL" -Detail "Not found: $PcapPath" -Remediation "Verify the -OfflinePcap path and try again."
        }
        else {
            $tshark = Find-TShark
            if (-not $tshark) {
                Write-Status -Label "tshark" -Value "tshark.exe not found" -Level "FAIL"
                Add-CheckResult -List $checkResults -Check "tshark Availability" -Status "FAIL" -Detail "tshark.exe not found" -Remediation "Install Wireshark, or add tshark.exe to your PATH, then re-run."
            }
            else {
                Write-Section "Wire (TCP) analysis"
                try {
                    $wire = Invoke-WirePcapAnalysis -TSharkPath $tshark -PcapPath $PcapPath -TargetAddress $TargetAddress -TargetPort $Port
                    $wireStatus = Get-VerdictStatus -Verdict $wire.Verdict
                    Write-Status -Label "TCP Verdict" -Value $wire.Verdict -Level $wireStatus
                    Add-CheckResult -List $checkResults -Check "TCP Wire Analysis" -Status $wireStatus -Detail $wire.Verdict -Remediation (Get-RemediationHint -Verdict $wire.Verdict)
                }
                catch {
                    Write-Status -Label "TCP Wire Analysis" -Value $_.Exception.Message -Level "FAIL"
                    Add-CheckResult -List $checkResults -Check "TCP Wire Analysis" -Status "FAIL" -Detail $_.Exception.Message -Remediation "Confirm the capture file is a valid .pcapng and that tshark can read it."
                }

                Write-Section "ARP analysis"
                try {
                    $arp = Invoke-ArpPcapAnalysis -TSharkPath $tshark -PcapPath $PcapPath -TargetAddress $TargetAddress
                    $arpStatus = Get-VerdictStatus -Verdict $arp.Verdict
                    Write-Status -Label "ARP Verdict" -Value $arp.Verdict -Level $arpStatus
                    Add-CheckResult -List $checkResults -Check "ARP Analysis" -Status $arpStatus -Detail $arp.Verdict -Remediation (Get-RemediationHint -Verdict $arp.Verdict)
                }
                catch {
                    Write-Status -Label "ARP Analysis" -Value $_.Exception.Message -Level "FAIL"
                    Add-CheckResult -List $checkResults -Check "ARP Analysis" -Status "FAIL" -Detail $_.Exception.Message -Remediation "Confirm the capture file contains ARP traffic for the target address."
                }

                Write-Section "$Protocol application-layer analysis"
                try {
                    $protocolAnalysis =
                        if ($Protocol -eq "OPCUA") { Invoke-OpcUaPcapAnalysis -TSharkPath $tshark -PcapPath $PcapPath -TargetAddress $TargetAddress -TargetPort $Port }
                        else { Invoke-S7PcapAnalysis -TSharkPath $tshark -PcapPath $PcapPath -TargetAddress $TargetAddress -TargetPort $Port }
                    $protocolStatus = Get-VerdictStatus -Verdict $protocolAnalysis.Verdict
                    Write-Status -Label "$Protocol Verdict" -Value $protocolAnalysis.Verdict -Level $protocolStatus
                    Add-CheckResult -List $checkResults -Check "$Protocol Application Analysis" -Status $protocolStatus -Detail $protocolAnalysis.Verdict -Remediation (Get-RemediationHint -Verdict $protocolAnalysis.Verdict)
                }
                catch {
                    Write-Status -Label "$Protocol Application Analysis" -Value $_.Exception.Message -Level "FAIL"
                    Add-CheckResult -List $checkResults -Check "$Protocol Application Analysis" -Status "FAIL" -Detail $_.Exception.Message -Remediation "Confirm the capture includes traffic on the target port/protocol."
                }

                if ($wire -and $arp) {
                    $assessment = Get-OtPcapAssessment -WireAnalysis $wire -ArpAnalysis $arp -ProtocolAnalysis $protocolAnalysis
                    Write-Section "Assessment"
                    Write-Status -Label "Fault Domain" -Value $assessment.FaultDomain -Level $(if ($assessment.FaultDomain -eq "none") { "PASS" } else { "FAIL" })
                    Write-Status -Label "Confidence" -Value $assessment.Confidence -Level "INFO"
                    Write-Host $assessment.Reason
                    $overallStatus = if ($assessment.FaultDomain -eq "none") { "PASS" } else { "FAIL" }
                    Add-CheckResult -List $checkResults -Check "Overall Assessment" -Status $overallStatus -Detail $assessment.FaultDomain -Remediation $assessment.Reason
                }

                $summary = [PSCustomObject]@{
                    Mode             = "Offline"
                    GeneratedUtc     = [DateTime]::UtcNow.ToString("o")
                    Target           = [PSCustomObject]@{ Address = $TargetAddress; Protocol = $Protocol; Port = $Port }
                    WireAnalysis     = $wire
                    ArpAnalysis      = $arp
                    ProtocolAnalysis = $protocolAnalysis
                    Assessment       = $assessment
                    CapturePath      = $PcapPath
                }
                Save-Json -InputObject $summary -Path $summaryPath
                Write-Status -Label "Summary" -Value $summaryPath -Level "INFO"
            }
        }
    }
    catch {
        Write-Status -Label "Unhandled Error" -Value $_.Exception.Message -Level "FAIL"
        Add-CheckResult -List $checkResults -Check "Unhandled Error" -Status "FAIL" -Detail $_.Exception.Message -Remediation "Review the console output above for the failing step and re-run."
    }
    finally {
        Export-CheckResultsCsv -Results $checkResults -Path $csvPath
        Write-Status -Label "CSV Report" -Value $csvPath -Level "INFO"
        Write-CheckSummary -Results $checkResults
    }
}

function Invoke-LiveDiagnostic {
    Write-Title "OT Virtual Path Diagnostic - Live Capture"
    $checkResults = [System.Collections.Generic.List[object]]::new()

    $runId = Get-Date -Format "yyyyMMdd-HHmmss"
    $runDir = Join-Path $OutputDirectory $runId
    $csvPath = Join-Path $PSScriptRoot ("DiagnosticReport-{0}.csv" -f $runId)
    $finalAssessment = [PSCustomObject]@{ FaultDomain = "unknown"; Confidence = "Low"; NextAction = "Run did not complete far enough to produce an assessment." }
    $topology = $null

    try {
        New-Item -ItemType Directory -Path $runDir -Force | Out-Null

        Write-Section "Resolving Hyper-V topology"
        try {
            $topology = Resolve-HyperVTopology
            Write-Status -Label "VM" -Value $topology.VM.Name -Level "PASS"
            Write-Status -Label "VM Adapter" -Value "$($topology.VMNetworkAdapter.Name) ($($topology.VMNetworkAdapter.MacAddress))" -Level "PASS"
            Write-Status -Label "vSwitch" -Value "$($topology.VMSwitch.Name) [$($topology.VMSwitch.SwitchType)]" -Level "PASS"
            Add-CheckResult -List $checkResults -Check "Hyper-V Topology Resolution" -Status "PASS" -Detail "$($topology.VM.Name) -> $($topology.VMSwitch.Name)"
            if ($topology.PhysicalAdapter) {
                Write-Status -Label "Physical Adapter" -Value "$($topology.PhysicalAdapter.Name) ($($topology.PhysicalAdapter.Status))" -Level "PASS"
                Add-CheckResult -List $checkResults -Check "Physical Adapter Resolution" -Status "PASS" -Detail $topology.PhysicalAdapter.Name
            }
            else {
                Write-Status -Label "Physical Adapter" -Value "Not resolved - switch is not bound to a single physical NIC" -Level "WARN"
                Add-CheckResult -List $checkResults -Check "Physical Adapter Resolution" -Status "WARN" -Detail "Not resolved" -Remediation "Bind the vSwitch to a single physical NIC, or select an External switch type."
            }
        }
        catch {
            Write-Status -Label "Hyper-V Topology" -Value $_.Exception.Message -Level "FAIL"
            Add-CheckResult -List $checkResults -Check "Hyper-V Topology Resolution" -Status "FAIL" -Detail $_.Exception.Message -Remediation "Ensure Hyper-V is installed, the OT VM is running, and re-run."
        }

        Write-Section "Target"
        $targetAddress = Read-IPv4 -Prompt "Target IPv4 address"
        $protocol = Select-One -Title "Application protocol" -Items @("OPCUA", "S7") -DisplayScript { param($p) $p }
        $defaultPort = if ($protocol -eq "OPCUA") { 4840 } else { 102 }
        $portInput = Read-Host "Target port [$defaultPort]"
        $targetPort = if ([string]::IsNullOrWhiteSpace($portInput)) { $defaultPort } else { [int]$portInput }
        $prefixInput = Read-Host "Local subnet prefix length [24]"
        $prefixLength = if ([string]::IsNullOrWhiteSpace($prefixInput)) { 24 } else { [int]$prefixInput }

        $localAddress = $null
        if ($topology -and $topology.PhysicalAdapter) {
            $localIp = Get-NetIPAddress -InterfaceAlias $topology.PhysicalAdapter.Name -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($localIp) { $localAddress = $localIp.IPAddress }
        }
        if (-not $localAddress) { $localAddress = Read-IPv4 -Prompt "Local (physical adapter) IPv4 address" }

        Write-Section "Pre-capture checks"
        $subnetValidation = $null
        try {
            $subnetValidation = Get-OtSubnetValidation -LocalAddress $localAddress -TargetAddress $targetAddress -PrefixLength $prefixLength
            Write-Status -Label "Path Type" -Value $subnetValidation.PathType -Level "INFO"
        }
        catch {
            Write-Status -Label "Subnet Validation" -Value $_.Exception.Message -Level "FAIL"
            Add-CheckResult -List $checkResults -Check "Subnet Validation" -Status "FAIL" -Detail $_.Exception.Message -Remediation "Verify the local and target IPv4 addresses and the subnet prefix length, then re-run."
        }

        try {
            $arpCheck = Test-ArpReachability -TargetAddress $targetAddress
            Write-Status -Label "ARP Reachability" -Value "$($arpCheck.State)" -Level $(if ($arpCheck.Reachable) { "PASS" } else { "FAIL" })
            Add-CheckResult -List $checkResults -Check "ARP Reachability" -Status $(if ($arpCheck.Reachable) { "PASS" } else { "FAIL" }) -Detail $arpCheck.State -Remediation "Target did not respond to ARP. Check cable, switch port, and that the device is powered on and on the same L2 segment."
        }
        catch {
            Write-Status -Label "ARP Reachability" -Value $_.Exception.Message -Level "FAIL"
            Add-CheckResult -List $checkResults -Check "ARP Reachability" -Status "FAIL" -Detail $_.Exception.Message -Remediation "Confirm you have permission to query the ARP/neighbor cache (run elevated) and that the target address is valid."
        }

        if ($topology -and $topology.PhysicalAdapter) {
            try {
                $staticIp = Get-StaticIpValidation -InterfaceAlias $topology.PhysicalAdapter.Name
                Write-Status -Label "Addressing" -Value $(if ($staticIp.IsStatic) { "Static ($($staticIp.Address)/$($staticIp.PrefixLength))" } else { "DHCP ($($staticIp.Address))" }) -Level "INFO"

                $dns = Get-DnsClientSnapshot -InterfaceAlias $topology.PhysicalAdapter.Name
                Write-Status -Label "DNS Servers" -Value ($dns.Servers -join ", ") -Level "INFO"
            }
            catch {
                Write-Status -Label "Addressing/DNS" -Value $_.Exception.Message -Level "WARN"
                Add-CheckResult -List $checkResults -Check "Addressing/DNS" -Status "WARN" -Detail $_.Exception.Message -Remediation "Confirm the physical adapter name is correct and the DNS client cmdlets are available on this system."
            }
        }

        try {
            $firewall = Get-FirewallSnapshot -TargetPort $targetPort -Transport "TCP"
            Write-Status -Label "Firewall" -Value $(if ($firewall.HasBlockingRule) { "Blocking rule found for port $targetPort" } else { "No blocking rule for port $targetPort" }) -Level $(if ($firewall.HasBlockingRule) { "WARN" } else { "PASS" })
            Add-CheckResult -List $checkResults -Check "Firewall" -Status $(if ($firewall.HasBlockingRule) { "WARN" } else { "PASS" }) -Detail $(if ($firewall.HasBlockingRule) { "Blocking rule found for port $targetPort" } else { "No blocking rule" }) -Remediation "Remove or adjust the blocking firewall rule for the target port, or add an explicit allow rule."
        }
        catch {
            Write-Status -Label "Firewall" -Value $_.Exception.Message -Level "FAIL"
            Add-CheckResult -List $checkResults -Check "Firewall" -Status "FAIL" -Detail $_.Exception.Message -Remediation "Confirm you have permission to query Windows Firewall rules (run elevated) and try again."
        }

        try {
            $tcpBaseline = Get-TcpConnectionSnapshot -RemoteAddress $targetAddress -RemotePort $targetPort
            Write-Status -Label "Existing TCP Sessions" -Value $tcpBaseline.EstablishedCount -Level "INFO"
        }
        catch {
            Write-Status -Label "TCP Snapshot" -Value $_.Exception.Message -Level "WARN"
            Add-CheckResult -List $checkResults -Check "TCP Snapshot" -Status "WARN" -Detail $_.Exception.Message -Remediation "Confirm Get-NetTCPConnection is available and you have permission to query active connections."
        }

        if (-not ($topology -and $topology.PhysicalAdapter)) {
            Write-Status -Label "Capture" -Value "No Hyper-V VM/physical adapter resolved - cannot start Pktmon capture" -Level "FAIL"
            Add-CheckResult -List $checkResults -Check "Pktmon Capture" -Status "FAIL" -Detail "No Hyper-V VM/physical adapter resolved" -Remediation "Start the Hyper-V OT VM with its vSwitch bound to a physical adapter (External switch), then re-run for a full capture-based assessment. The ARP/Firewall/TCP checks above are still valid without it."
            return
        }

        if (-not (Confirm-Yes -Prompt "Proceed with Pktmon capture on this path?")) {
            Write-Status -Label "Capture" -Value "User declined to start capture" -Level "WARN"
            Add-CheckResult -List $checkResults -Check "Pktmon Capture" -Status "WARN" -Detail "Skipped by user"
            return
        }

        $etlPath = Join-Path $runDir "capture.etl"
        $pcapPath = Join-Path $runDir "capture.pcapng"
        $wire = $null; $arp = $null; $protocolAnalysis = $null; $crossComponent = $null
        $packetAssessment = [PSCustomObject]@{ FaultDomain = "none"; Confidence = "Low"; Reason = "No PCAP analysis performed." }

        try {
            Write-Section "Starting capture"
            Start-PktmonDeepCapture -OutputEtlPath $etlPath -PhysicalIfIndex $topology.PhysicalAdapter.ifIndex -TargetPort $targetPort
            $dropBefore = Get-PktmonDropSnapshot

            Write-Host ""
            Write-Host "Capture running. Reproduce the fault, then press Ctrl+C to stop and analyze." -ForegroundColor Cyan
            $lastHeartbeat = Get-Date
            $lastTopologyCheck = Get-Date

            try {
                while ($true) {
                    $now = Get-Date
                    if ($topology -and ($now - $lastTopologyCheck).TotalSeconds -ge 5) {
                        $health = Get-TopologyHealth -Topology $topology
                        if (-not $health.Healthy) {
                            Write-Status -Label "Topology Drift" -Value ($health.DriftList -join "; ") -Level "FAIL"
                        }
                        if ($topology.PhysicalAdapter) {
                            $linkStatus = Get-QuickLinkStatus -InterfaceDescription $topology.PhysicalAdapter.InterfaceDescription
                            if ($linkStatus -ne "Up") {
                                Write-Status -Label "Physical Link" -Value $linkStatus -Level "FAIL"
                            }
                        }
                        $lastTopologyCheck = $now
                    }
                    if (($now - $lastHeartbeat).TotalSeconds -ge 30) {
                        Write-Status -Label "Heartbeat" -Value "Capture still running ($([int]((Get-Date) - $lastHeartbeat).TotalSeconds)s since last)" -Level "INFO"
                        $lastHeartbeat = $now
                    }
                    Start-Sleep -Milliseconds 500
                }
            }
            finally {
                Write-Section "Stopping capture and analyzing"
                try {
                    Stop-PktmonCaptureAndConvert -EtlPath $etlPath -PcapPath $pcapPath | Out-Null
                    $dropAfter = Get-PktmonDropSnapshot
                    Save-PktmonDropText -Snapshot $dropAfter -Path (Join-Path $runDir "pktmon-drops.txt")
                    $crossComponent = Invoke-PktmonCrossComponentAnalysis -BeforeSnapshot $dropBefore -AfterSnapshot $dropAfter
                    Add-CheckResult -List $checkResults -Check "Pktmon Drops" -Status $(if ($crossComponent.DropsObserved) { "WARN" } else { "PASS" }) -Detail "Delta: $($crossComponent.DropDelta)" -Remediation "Pktmon recorded packet drops during capture. Check vSwitch extensions, NIC drivers, and offload settings."
                }
                catch {
                    Write-Status -Label "Pktmon Stop/Convert" -Value $_.Exception.Message -Level "FAIL"
                    Add-CheckResult -List $checkResults -Check "Pktmon Stop/Convert" -Status "FAIL" -Detail $_.Exception.Message -Remediation "Confirm Pktmon is installed, the ETL capture file was not removed, and re-run the capture."
                }

                $tshark = Find-TShark
                if ($tshark -and (Test-Path $pcapPath)) {
                    try {
                        $wire = Invoke-WirePcapAnalysis -TSharkPath $tshark -PcapPath $pcapPath -TargetAddress $targetAddress -TargetPort $targetPort
                        Add-CheckResult -List $checkResults -Check "TCP Wire Analysis" -Status (Get-VerdictStatus -Verdict $wire.Verdict) -Detail $wire.Verdict -Remediation (Get-RemediationHint -Verdict $wire.Verdict)

                        $arp = Invoke-ArpPcapAnalysis -TSharkPath $tshark -PcapPath $pcapPath -TargetAddress $targetAddress
                        Add-CheckResult -List $checkResults -Check "ARP Analysis" -Status (Get-VerdictStatus -Verdict $arp.Verdict) -Detail $arp.Verdict -Remediation (Get-RemediationHint -Verdict $arp.Verdict)

                        $protocolAnalysis =
                            if ($protocol -eq "OPCUA") { Invoke-OpcUaPcapAnalysis -TSharkPath $tshark -PcapPath $pcapPath -TargetAddress $targetAddress -TargetPort $targetPort }
                            else { Invoke-S7PcapAnalysis -TSharkPath $tshark -PcapPath $pcapPath -TargetAddress $targetAddress -TargetPort $targetPort }
                        Add-CheckResult -List $checkResults -Check "$protocol Application Analysis" -Status (Get-VerdictStatus -Verdict $protocolAnalysis.Verdict) -Detail $protocolAnalysis.Verdict -Remediation (Get-RemediationHint -Verdict $protocolAnalysis.Verdict)

                        $packetAssessment = Get-OtPcapAssessment -WireAnalysis $wire -ArpAnalysis $arp -ProtocolAnalysis $protocolAnalysis
                    }
                    catch {
                        Write-Status -Label "PCAP Analysis" -Value $_.Exception.Message -Level "FAIL"
                        Add-CheckResult -List $checkResults -Check "PCAP Analysis" -Status "FAIL" -Detail $_.Exception.Message -Remediation "Confirm tshark can parse capture.pcapng and that the target address/port are correct."
                    }
                }
                else {
                    Write-Status -Label "tshark" -Value "Not found or capture missing - skipping PCAP protocol analysis" -Level "WARN"
                    Add-CheckResult -List $checkResults -Check "PCAP Analysis" -Status "WARN" -Detail "tshark.exe not found, or no capture file was produced" -Remediation "Install Wireshark or add tshark.exe to PATH to enable capture analysis."
                }

                $finalTopologyHealth = if ($topology) { Get-TopologyHealth -Topology $topology } else { [PSCustomObject]@{ Healthy = $false; DriftList = @("Topology was never resolved") } }
                Add-CheckResult -List $checkResults -Check "Topology Drift" -Status $(if ($finalTopologyHealth.Healthy) { "PASS" } else { "FAIL" }) -Detail $(if ($finalTopologyHealth.Healthy) { "No drift" } else { $finalTopologyHealth.DriftList -join "; " }) -Remediation "Verify the VM is running, its NIC is connected, and the vSwitch binding has not changed."

                $finalLinkStatus = if ($topology -and $topology.PhysicalAdapter) { Get-QuickLinkStatus -InterfaceDescription $topology.PhysicalAdapter.InterfaceDescription } else { "Unknown" }
                Add-CheckResult -List $checkResults -Check "Physical Link" -Status $(if ($finalLinkStatus -eq "Up") { "PASS" } else { "FAIL" }) -Detail $finalLinkStatus -Remediation "Check the network cable, switch port, and NIC status; reseat or replace the cable if needed."

                $finalAssessment = Get-FinalAssessment -TopologyHealth $finalTopologyHealth -PhysicalLinkStatus $finalLinkStatus -PktmonCrossComponent $crossComponent -PacketAssessment $packetAssessment
                Add-CheckResult -List $checkResults -Check "Overall Assessment" -Status $(if ($finalAssessment.FaultDomain -eq "none") { "PASS" } else { "FAIL" }) -Detail $finalAssessment.FaultDomain -Remediation $finalAssessment.NextAction

                try {
                    $summary = New-RunSummary -RunId $runId -TargetAddress $targetAddress -Protocol $protocol -TargetPort $targetPort `
                        -Topology $topology -SubnetValidation $subnetValidation -ArpAnalysis $arp -WireAnalysis $wire `
                        -ProtocolAnalysis $protocolAnalysis -PktmonCrossComponent $crossComponent -FinalAssessment $finalAssessment -PcapPath $pcapPath
                    Save-Json -InputObject $summary -Path (Join-Path $runDir "summary.json")
                }
                catch {
                    Write-Status -Label "Summary JSON" -Value $_.Exception.Message -Level "WARN"
                }
            }
        }
        catch {
            Write-Status -Label "Capture" -Value $_.Exception.Message -Level "FAIL"
            Add-CheckResult -List $checkResults -Check "Pktmon Capture" -Status "FAIL" -Detail $_.Exception.Message -Remediation "Confirm Pktmon is available and the session is elevated, then re-run."
        }
    }
    catch {
        Write-Status -Label "Unhandled Error" -Value $_.Exception.Message -Level "FAIL"
        Add-CheckResult -List $checkResults -Check "Unhandled Error" -Status "FAIL" -Detail $_.Exception.Message -Remediation "Review the console output above for the failing step and re-run."
    }
    finally {
        Write-Title "DIAGNOSTIC ASSESSMENT"
        Write-Status -Label "Fault Domain" -Value $finalAssessment.FaultDomain -Level $(if ($finalAssessment.FaultDomain -eq "none") { "PASS" } elseif ($finalAssessment.FaultDomain -eq "unknown") { "WARN" } else { "FAIL" })
        Write-Status -Label "Confidence" -Value $finalAssessment.Confidence -Level "INFO"
        Write-Host $finalAssessment.NextAction
        Write-Status -Label "Run Artifacts" -Value $runDir -Level "INFO"

        Export-CheckResultsCsv -Results $checkResults -Path $csvPath
        Write-Status -Label "CSV Report" -Value $csvPath -Level "INFO"
        Write-CheckSummary -Results $checkResults
    }
}

# --- Entry point ---------------------------------------------------------

if ($OfflinePcap) {
    if (-not $OfflineTargetAddress -or -not $OfflineProtocol -or -not $OfflinePort) {
        throw "Offline mode requires -OfflineTargetAddress, -OfflineProtocol, and -OfflinePort."
    }
    Invoke-OfflineAnalysis -PcapPath $OfflinePcap -TargetAddress $OfflineTargetAddress -Protocol $OfflineProtocol -Port $OfflinePort
    return
}

if (-not $SkipElevationCheck -and -not (Test-IsAdministrator)) {
    Write-Host "Administrator privileges are required (Hyper-V and Pktmon). Relaunching elevated..." -ForegroundColor Yellow
    $scriptPath = $MyInvocation.MyCommand.Path
    Start-Process -FilePath "powershell.exe" -Verb RunAs -ArgumentList @(
        "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", "`"$scriptPath`"", "-SkipElevationCheck"
    )
    return
}

Invoke-LiveDiagnostic
