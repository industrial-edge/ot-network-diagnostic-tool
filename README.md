# Industrial Edge Quick Setup Network Diagnostic Tool for Operational Technology (OT)

A self-contained PowerShell tool that checks the network path from a Hyper-V hosted OT connector/gateway Virtual Machine (VM) to a Programmable Logic Controller (PLC)/OT device (OPC Unified Architecture (OPC UA) or S7), layer by layer, and produces a `PASS` / `WARN` / `FAIL` report with remediation suggestions.

> **Audience: OT/network-facing tool.** Use this when an OT connector VM can't reach a PLC or OT device, so you can pinpoint whether the fault is Hyper-V topology drift, the physical link, Address Resolution Protocol (ARP)/Layer 2 (L2) reachability, Windows Firewall, or the application-layer (OPC UA/S7) session.

Below you can find the structure of this document:

- [Description](#description)
  - [Overview](#overview)
  - [Architecture](#architecture)
- [Prerequisites](#prerequisites)
- [Dependencies](#dependencies)
- [Installation](#installation)
- [Usage](#usage)
  - [Step-by-step](#step-by-step)
  - [Offline mode](#offline-mode)
  - [Parameters](#parameters)
  - [Output](#output)
- [Diagnostic Coverage](#diagnostic-coverage)
- [Documentation](#documentation)
- [Support](#support)

## Description

### Overview

When an OT connector/gateway VM can't reach a PLC or OT device, the root cause is usually somewhere in the Hyper-V → network path, not in the connector application itself. This tool checks the connection from the Hyper-V host through the OT connector/gateway VM to the target PLC/OT device (OPC UA or S7), examining Hyper-V topology, physical link state, ARP/L2 reachability, Windows Firewall rules, and TCP/application-layer behavior via live Pktmon capture analysis. It then reports a `PASS`, `WARN`, or `FAIL` for each check, with a short suggested fix for every failure.

It is intended to be run by whoever is troubleshooting the connectivity issue (engineer, IT/OT administrator, support person) **before** escalating, so the failing layer is already identified and evidenced by a capture.

### Architecture

The purpose of this diagnostic tool is to validate that the OT connector VM can reach the target PLC/OT device, and if not, to detect where in the network path the issue occurs.

It is recommended to run the tool from an **Engineer Laptop** connected to the same **Plant LAN/WAN** as the IPC and PLC, as shown in the diagram:

![OT virtual path architecture](docs/graphics/OTarchitecture.png)

The diagram shows the complete network topology from plant to cloud. The OT diagnostic tool focuses specifically on the **plant-side path** - diagnosing connectivity from the OT connector VM to the PLC.

Inside the IPC, the **OT connector VM** connects through a **Hyper-V vSwitch** to a **physical network adapter**, which then communicates over the **Plant LAN/WAN** to reach the **PLC (OPC UA/S7)** target device.

The tool needs access to the IPC's Hyper-V environment because it:
- Inspects the VM's network adapter configuration and vSwitch binding
- Verifies the vSwitch is connected to the correct physical network adapter  
- Captures network traffic at the physical adapter level using Pktmon
- Analyzes the complete path from VM to PLC device

The tool walks through each hop in this path and reports exactly where the connectivity breaks - whether it's Hyper-V virtual networking, the physical link, ARP/Layer 2, firewall rules, or the OPC UA/S7 application session.

> **vSwitch type matters.** The physical-adapter resolution and physical-link checks only make sense if the VM's vSwitch is **External** (bound to a real Network Interface Card (NIC)). If the vSwitch is **Internal** or **Private**, there is no physical adapter to resolve, and those checks will `WARN` rather than reflecting a real network path. This is expected, not a tool bug.

## Prerequisites

- Windows host with Hyper-V enabled and the OT connector/gateway VM running, with its vSwitch bound to a physical adapter (External switch)
- The target Internet Protocol version 4 (IPv4) address of the PLC/OT device (OPC UA or S7) you want to diagnose
- Administrator/elevated PowerShell session (Hyper-V and Pktmon both require elevation). Not required for offline `.pcapng` analysis.

## Dependencies

No third-party installers required for the core checks. Everything except capture analysis comes built into Windows:

- PowerShell 5.1+ (included with Windows by default)
- Built-in Windows cmdlets/tools already present on any Windows host: `Get-VM`, `Get-VMNetworkAdapter`, `Get-VMSwitch`, `Get-NetAdapter`, `Get-NetIPAddress`, `Get-NetFirewallRule`, `Get-NetTCPConnection`, `Get-DnsClientServerAddress`, `arp`
- `Pktmon.exe` (built into Windows 10/11, used for the live capture)

Optional:
- `tshark.exe` (installed with [Wireshark](https://www.wireshark.org/)) is used to analyze the capture for TCP/ARP/OPC UA/S7 verdicts. If it isn't found, the tool logs a `WARN` and skips capture analysis instead of failing.

## Installation

There is nothing to install or compile. Just get a copy of the `src` folder onto the machine you'll run the diagnostic from.

1. On the repository's web page, use **Code → Download ZIP** (or equivalent) to download the project as a ZIP file.
2. Extract the ZIP anywhere.
3. You now have the `src` folder (containing `OT-VirtualPath-Diagnostic.ps1` and the `Modules` subfolder) ready to run and no further setup is needed.

## Usage

### Step-by-step

> **Shortcut:** You can skip steps 1-3 below by right-clicking `OT-VirtualPath-Diagnostic.ps1` in File Explorer and choosing **Run with PowerShell** as Administrator. You'll still be prompted for the target device details as in step 5.

1. Open **Windows PowerShell** (right-click → *Run as Administrator* recommended, or just let the script relaunch itself elevated).
2. Navigate to the `src` folder:
   ```powershell
   cd "C:\path\to\OT side\src"
   ```
3. If script execution is blocked on this machine, allow the script to run for this session only:
   ```powershell
   Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
   ```
4. Run the tool:
   ```powershell
   .\OT-VirtualPath-Diagnostic.ps1
   ```
5. When prompted, enter the **target IPv4 address**, choose the **application protocol** (`OPCUA` or `S7`), and confirm the port and local subnet prefix length (press Enter to accept the defaults shown).

   ![Enter IP prompt (sensitive information blurred)](docs/graphics/enterIP.png)

6. Confirm when asked to start the Pktmon capture, then reproduce the fault. Watch the checks run in the console — each prints `[PASS]`, `[WARN]`, `[FAIL]`, or `[INFO]`; failures include a `-> Suggestion:` line with a quick fix to try.

7. Press **Ctrl+C** to stop the capture and let the tool analyze it and produce the assessment.
8. Review the **DIAGNOSTIC REPORT SUMMARY** table and totals printed at the end.

9. The capture file, drop log, and `summary.json` are saved under `runs/<timestamp>/` next to the script; the Comma-Separated Values (CSV) report (`DiagnosticReport-<timestamp>.csv`) is saved directly next to the script. Attach the CSV when escalating an issue.

### Offline mode

Analyze a capture you already have, without needing admin/Hyper-V:

```powershell
cd "C:\path\to\OT side\src"
powershell.exe -NoProfile -File .\OT-VirtualPath-Diagnostic.ps1 `
    -OfflinePcap .\capture.pcapng -OfflineTargetAddress 192.0.2.50 -OfflineProtocol OPCUA -OfflinePort 4840
```

![Offline mode analysis (sensitive information blurred)](docs/graphics/offlinemode.png)

### Parameters

You can also supply parameters up front instead of being prompted:

| Parameter | Default | Description |
|---|---|---|
| `-OfflinePcap` | *(none — runs live capture mode)* | Path to an existing `.pcapng` file to analyze instead of running a live capture |
| `-OfflineTargetAddress` | *(required with `-OfflinePcap`)* | Target IPv4 address to analyze in offline mode |
| `-OfflineProtocol` | *(required with `-OfflinePcap`)* | `OPCUA` or `S7` |
| `-OfflinePort` | *(required with `-OfflinePcap`)* | Target TCP port to analyze in offline mode |
| `-SkipElevationCheck` | `$false` | Switch to skip the administrator elevation check/relaunch (used internally after the script relaunches itself elevated) |

Example:

```powershell
.\OT-VirtualPath-Diagnostic.ps1 -OfflinePcap .\capture.pcapng -OfflineTargetAddress 192.0.2.50 -OfflineProtocol OPCUA -OfflinePort 4840
```

### Output

- **Console**: live `[PASS]` / `[WARN]` / `[FAIL]` / `[INFO]` output per check, with a `-> Suggestion:` line under every failure, plus a summary table and totals at the end.
- **CSV report**: `DiagnosticReport-<timestamp>.csv`, saved directly next to the script (both offline and live modes), containing `Check`, `Status`, `Detail`, and `Remediation` columns for every check — useful for attaching to a support ticket or comparing runs over time.

## Diagnostic Coverage

| Area | What's checked |
|---|---|
| Hyper-V topology | VM → vSwitch → physical adapter resolution, drift detection between runs |
| Physical / Data Link | Physical link state, ARP/L2 reachability to the target |
| Network / Addressing | Static/Dynamic Host Configuration Protocol (DHCP) addressing, Domain Name System (DNS) client configuration, subnet match (direct vs. routed path) |
| Transport | Windows Firewall/WFP blocking rules, existing TCP session snapshot, TCP handshake/reset/retransmission analysis (tshark) |
| Application | OPC UA / S7 application-layer gap and fault-code detection from the capture (passive only) |
| Overall assessment | Combines all evidence above into a single fault-domain verdict with a suggested next action |

**Fault domains** (the `Overall Assessment` check's `Detail` value):

| Fault domain | Where to look |
|---|---|
| `hyper-v-link` | Hyper-V vSwitch/VM-NIC drift or physical link down |
| `endpoint-network-path` | Cable, switch, ARP, routing — the network between host and device |
| `endpoint-service` | Device is reachable but the service/port on it is down or refusing |
| `opcua-session` | Application-layer (OPC UA/S7) gap or fault codes; network path is fine |
| `common-mode-path` | Retransmission/packet loss or Pktmon-observed drops on the shared path |
| `none` | No fault signature found in this run |

For the full list of failure scenarios and which checks/features implement them, see [Scenarios.md](docs/Scenarios.md).

## Documentation

- [Scenarios.md](docs/Scenarios.md) — failure scenarios and diagnostic feature mapping

## Support

Attach the generated CSV report (`DiagnosticReport-<timestamp>.csv`) and the console output when escalating to Siemens support.