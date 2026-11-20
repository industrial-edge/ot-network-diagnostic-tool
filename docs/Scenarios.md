# OT Virtual Path Diagnostic Features based on Failure Scenarios Observed in OT Troubleshooting

In this document we outline the representative OT network failure scenarios we identified during real-world Hyper-V-hosted OT connector/gateway troubleshooting, and the diagnostic features actually implemented in the tool (`OT-VirtualPath-Diagnostic.ps1` / `Modules/*.psm1`) to address each scenario.

> Note: the tool runs on the **Hyper-V host**, not inside the guest VM or on the OT/PLC device itself. Host-side checks (topology, firewall, addressing) inspect the host's Hyper-V configuration and network stack on the path to the VM. Wire-level verdicts (ARP, TCP, OPC UA, S7) come from a passive Pktmon/tshark capture taken on that path — the tool never sends OPC UA/S7 application traffic itself.

## Scenario 1 — Hyper-V Topology Drift

**Root Causes**
- VM network adapter reassigned to a different virtual switch after the topology was last known-good
- VM adapter's MAC address changed (adapter replaced/reconfigured)
- VM network adapter disconnected (`Connected = False`) without the VM itself stopping

**Diagnostic Features**
- Resolve the VM → vSwitch → physical adapter path at the start of the run (`Resolve-HyperVTopology`)
- Re-check that mapping against a live snapshot and flag any drift: switch change, MAC change, disconnected adapter, or VM no longer running (`Get-TopologyHealth`)
- Surface drift as a `hyper-v-link` fault domain with high confidence in the final assessment

---

## Scenario 2 — Physical Link Down / Cabling or Switch Port Issue

**Root Causes**
- Physical NIC unplugged or cable fault
- Switch port disabled/misconfigured
- NIC driver issue

**Diagnostic Features**
- Snapshot the physical adapter bound to the external vSwitch, including link status and speed (`Get-AdapterSnapshot`, `Get-QuickLinkStatus`)
- A non-`Up` physical link status short-circuits the assessment straight to a `hyper-v-link` fault domain, ahead of any capture-based evidence

---

## Scenario 3 — Layer 2 / ARP Unreachability

**Root Causes**
- Target OT device powered off or not yet booted
- Host/VM and target on mismatched subnets or VLANs
- Switch not forwarding ARP between the VM's segment and the target's segment

**Diagnostic Features**
- Host-side ARP/neighbor-cache probe against the target address before capture (`Test-ArpReachability`)
- Capture-side ARP request/reply accounting from the `.pcapng` (`Invoke-ArpPcapAnalysis`) — no replies to observed requests yields a `TargetL2Unreachable` verdict
- Mapped to the `endpoint-network-path` fault domain with high confidence

---

## Scenario 4 — TCP SYN Timeout / Target Silent

**Root Causes**
- Target host powered off or unreachable at Layer 3
- Routing black hole between the VM and the target
- Host-based firewall on the target silently dropping inbound SYNs

**Diagnostic Features**
- TCP handshake accounting from the capture: SYNs sent with no corresponding SYN-ACK yields a `TargetSilent` verdict (`Invoke-WirePcapAnalysis`)
- Mapped to the `endpoint-network-path` fault domain with high confidence

---

## Scenario 5 — TCP Reset / Service Down on Target Port

**Root Causes**
- OPC UA server or S7 service not running, or bound to a different port, on the target device
- Target application crashed or was never started
- Target actively refusing the connection

**Diagnostic Features**
- TCP flag accounting detects RST packets on the target port, yielding a `TargetPortClosedOrReset` verdict (`Invoke-WirePcapAnalysis`)
- Mapped to the `endpoint-service` fault domain (path is fine; the service on the target isn't) with high confidence

---

## Scenario 6 — Packet Loss / Retransmission on the Shared Path

**Root Causes**
- Switch congestion or a faulty cable/port along the shared path
- NDIS/vSwitch filter or NIC driver/offload issue dropping frames
- Marginal Wi-Fi/uplink causing intermittent loss

**Diagnostic Features**
- Retransmission counting from the capture — more than a few retransmissions with no recovery yields a `PayloadBlackholeOrLoss` verdict (`Invoke-WirePcapAnalysis`), mapped to `common-mode-path`
- Pktmon drop-counter delta between a before/after snapshot taken around the capture window (`Invoke-PktmonCrossComponentAnalysis`) — additional drops during the run are reported as a `common-mode-path` fault domain even if the TCP stream itself looks otherwise healthy

---

## Scenario 7 — OPC UA / S7 Application-Layer Faults or Gaps

**Root Causes**
- OPC UA session/subscription interruptions, or the server returning fault status codes
- S7 requests targeting an invalid item address, or the PLC returning error return codes
- The PLC/controller program stalling, causing a publish/read gap with no traffic for an extended period

**Diagnostic Features**
- OPC UA: fault status-code detection and maximum inter-message gap against a configurable threshold, yielding `ServiceFaultStatusCodes` or `PublishGapDetected` (`Invoke-OpcUaPcapAnalysis`)
- S7: non-zero return-code detection and the same gap analysis, yielding `InvalidItemAddressErrors` or `ReadVarGapDetected` (`Invoke-S7PcapAnalysis`)
- Both are mapped to the `opcua-session` fault domain — network path is fine, the problem is at the application layer

---

## Scenario 8 — Windows Firewall / WFP Silently Blocking Outbound Traffic

**Root Causes**
- A local firewall rule blocks the target TCP/UDP port outbound from the host/VM
- Windows Filtering Platform (WFP) silently drops traffic without an obvious firewall rule match

**Diagnostic Features**
- Firewall profile state plus a scan for enabled `Block` rules matching the target port/transport (`Get-FirewallSnapshot`)
- Recent WFP Operational log block events, when that log is enabled, for corroborating evidence (`Get-WfpDiagnostics`)

---

## Scenario 9 — Static/DHCP Addressing or Subnet Mismatch

**Root Causes**
- VM assigned the wrong static IP address or prefix length
- DHCP lease expired or unavailable, leaving the VM on an APIPA address
- VM and target OT device on mismatched subnets, preventing direct L2/L3 reachability

**Diagnostic Features**
- Static IP/prefix and DHCP-vs-static addressing mode validation on the VM's interface (`Get-StaticIpValidation`, `Get-DhcpDiagnostic`)
- Subnet/prefix-length validation between the VM's address and the target address, using the user-supplied or default `/24` prefix, as a pre-capture health check

---

## Additional Checks Implemented

These checks exist in the tool as general host/network diagnostics and aren't mapped to one of the specific scenarios above:

- **Addressing/DNS**: DNS client server-address snapshot on the VM's interface (`Get-DnsClientSnapshot`)
- **Transport**: existing TCP connection snapshot filtered to the target address/port, including established-connection count (`Get-TcpConnectionSnapshot`); a direct, timed TCP connect test to the target port as a quick pre-capture sanity check (`Test-BoundTcpEndpoint`)
- **Routing**: resolves which local interface/next-hop the host would use to reach the target, ahead of capture (`Get-HostProbeRoute`)
- **NIC tuning**: MTU, TCP receive-window auto-tuning level, and checksum-offload settings on the relevant adapter (`Get-NetshNetworkDiagnostics`)
- **Hyper-V policy**: VM network adapter VLAN mode/ID, port isolation mode, and any port ACLs configured on the adapter, for context when topology looks healthy but traffic still doesn't reach the target (`Get-HyperVPolicySnapshot`)
