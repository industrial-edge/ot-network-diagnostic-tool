#Requires -Version 5.1
Set-StrictMode -Version 2.0

# OTDiag.Topology.psm1
# Hyper-V VM / vSwitch / physical-adapter resolution and drift detection.
# Scope: Hyper-V only (VMware Workstation and bare "Physical IPC" modes are
# intentionally out of scope - see README "Scope" section).
# Depends on OTDiag.Common.psm1 being imported first.

function Get-PktmonProperties {
    param($Object, [string[]]$Names)
    foreach ($name in $Names) {
        if ($Object.PSObject.Properties.Name -contains $name) {
            $value = $Object.$name
            if ($null -ne $value -and $value -ne "") { return $value }
        }
    }
    return $null
}

function Convert-ToUInt32 {
    param($Value)
    $result = 0
    if ($null -ne $Value -and [uint32]::TryParse([string]$Value, [ref]$result)) { return $result }
    return $null
}

function Get-PktmonInventory {
    [CmdletBinding()]
    param()
    $raw = & pktmon.exe list --json 2>$null
    if (-not $raw) { return @() }
    try {
        $parsed = $raw | ConvertFrom-Json -ErrorAction Stop
    }
    catch {
        Write-Status -Label "Pktmon" -Value "Failed to parse 'pktmon list --json' output" -Level "WARN"
        return @()
    }

    $components = @()
    # pktmon's JSON layout varies across Windows builds; probe common shapes defensively.
    $candidates = @($parsed.Components, $parsed.NetworkAdapters, $parsed)
    foreach ($candidate in $candidates) {
        if ($candidate -is [System.Collections.IEnumerable] -and $candidate -isnot [string]) {
            foreach ($item in $candidate) {
                if ($null -eq $item) { continue }
                $id = Get-PktmonProperties -Object $item -Names @("Id", "ComponentId", "id")
                if ($null -eq $id) { continue }
                $components += [PSCustomObject]@{
                    Id          = [string]$id
                    Description = [string](Get-PktmonProperties -Object $item -Names @("Description", "Desc", "FriendlyName", "Name"))
                    MacAddress  = ConvertTo-NormalizedMac (Get-PktmonProperties -Object $item -Names @("MacAddress", "Mac", "PermanentMacAddress"))
                    IfIndex     = Get-PktmonProperties -Object $item -Names @("IfIndex", "InterfaceIndex", "MiniportIfIndex")
                }
            }
            if ($components.Count -gt 0) { break }
        }
    }
    return $components
}

function Resolve-PktmonHyperVPath {
    param(
        [Parameter(Mandatory)][array]$Inventory,
        [Parameter(Mandatory)][string]$VmAdapterMac,
        [string]$PhysicalAdapterDescription,
        [Nullable[int]]$PhysicalIfIndex
    )
    $vmComponent = $Inventory | Where-Object { $_.MacAddress -and $_.MacAddress -eq (ConvertTo-NormalizedMac $VmAdapterMac) } | Select-Object -First 1
    $physComponent = $Inventory | Where-Object {
        ($PhysicalIfIndex -and (Convert-ToUInt32 $_.IfIndex) -eq $PhysicalIfIndex) -or
        ($_.Description -and $PhysicalAdapterDescription -and $_.Description -like "*$PhysicalAdapterDescription*")
    } | Select-Object -First 1

    [PSCustomObject]@{
        VmComponentId       = if ($vmComponent) { $vmComponent.Id } else { $null }
        PhysicalComponentId = if ($physComponent) { $physComponent.Id } else { $null }
        Resolved            = [bool]($vmComponent -and $physComponent)
    }
}

function Resolve-HyperVTopology {
    [CmdletBinding()]
    param()

    if (-not (Get-Command Get-VM -ErrorAction SilentlyContinue)) {
        throw "Hyper-V PowerShell module is not available. Install the Hyper-V management tools and re-run."
    }

    $vms = @(Get-VM -ErrorAction SilentlyContinue | Where-Object { $_.State -eq 'Running' })
    if ($vms.Count -eq 0) {
        throw "No running Hyper-V virtual machines were found. Start the OT virtual machine and re-run."
    }
    $vm = Select-One -Title "Select the virtual machine to diagnose" -Items $vms -DisplayScript { param($v) "$($v.Name)  (State: $($v.State))" }

    $vmAdapters = @(Get-VMNetworkAdapter -VM $vm -ErrorAction SilentlyContinue)
    if ($vmAdapters.Count -eq 0) { throw "VM '$($vm.Name)' has no network adapters." }
    $vmAdapter = Select-One -Title "Select the VM network adapter" -Items $vmAdapters -DisplayScript { param($a) "$($a.Name)  MAC: $($a.MacAddress)  Switch: $($a.SwitchName)" }

    if (-not $vmAdapter.SwitchName) { throw "VM adapter '$($vmAdapter.Name)' is not connected to a virtual switch." }
    $vSwitch = Get-VMSwitch -Name $vmAdapter.SwitchName -ErrorAction SilentlyContinue
    if (-not $vSwitch) { throw "Could not resolve virtual switch '$($vmAdapter.SwitchName)'." }

    $physicalAdapter = $null
    if ($vSwitch.SwitchType -eq 'External') {
        $physicalAdapter = Get-NetAdapter -ErrorAction SilentlyContinue |
            Where-Object { $_.InterfaceDescription -eq $vSwitch.NetAdapterInterfaceDescription } |
            Select-Object -First 1
    }
    if (-not $physicalAdapter) {
        Write-Status -Label "Topology" -Value "Switch '$($vSwitch.Name)' is type '$($vSwitch.SwitchType)' (not bound to a single physical adapter)" -Level "WARN"
    }

    $inventory = Get-PktmonInventory
    $pktmonPath = $null
    if ($inventory.Count -gt 0 -and $physicalAdapter) {
        $pktmonPath = Resolve-PktmonHyperVPath -Inventory $inventory -VmAdapterMac $vmAdapter.MacAddress `
            -PhysicalAdapterDescription $physicalAdapter.InterfaceDescription -PhysicalIfIndex $physicalAdapter.ifIndex
    }

    [PSCustomObject]@{
        VM               = $vm
        VMNetworkAdapter = $vmAdapter
        VMSwitch         = $vSwitch
        PhysicalAdapter  = $physicalAdapter
        PktmonInventory  = $inventory
        PktmonPath       = $pktmonPath
    }
}

function Get-AdapterSnapshot {
    param([Parameter(Mandatory)][string]$InterfaceDescription)
    $adapter = Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.InterfaceDescription -eq $InterfaceDescription } | Select-Object -First 1
    if (-not $adapter) { return $null }
    [PSCustomObject]@{
        Name       = $adapter.Name
        Status     = $adapter.Status
        LinkSpeed  = $adapter.LinkSpeed
        MacAddress = $adapter.MacAddress
        IfIndex    = $adapter.ifIndex
    }
}

function Get-HostRouteSnapshot {
    Get-NetRoute -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Select-Object ifIndex, DestinationPrefix, NextHop, RouteMetric |
        Sort-Object ifIndex, DestinationPrefix
}

function Get-HostIpInterfaceSnapshot {
    Get-NetIPInterface -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Select-Object ifIndex, ConnectionState, Dhcp, Forwarding
}

function Get-HyperVPolicySnapshot {
    param([Parameter(Mandatory)]$VMNetworkAdapter)
    $vlan = Get-VMNetworkAdapterVlan -VMNetworkAdapter $VMNetworkAdapter -ErrorAction SilentlyContinue
    $isolation = Get-VMNetworkAdapterIsolation -VMNetworkAdapter $VMNetworkAdapter -ErrorAction SilentlyContinue
    $acls = @(Get-VMNetworkAdapterAcl -VMNetworkAdapter $VMNetworkAdapter -ErrorAction SilentlyContinue)
    [PSCustomObject]@{
        VlanMode      = if ($vlan) { $vlan.OperationMode } else { $null }
        VlanId        = if ($vlan) { $vlan.AccessVlanId } else { $null }
        IsolationMode = if ($isolation) { $isolation.IsolationMode } else { $null }
        AclCount      = $acls.Count
        Acls          = $acls | Select-Object Direction, Action, LocalIPAddress, RemoteIPAddress
    }
}

function Get-TopologyHealth {
    param([Parameter(Mandatory)]$Topology)

    $drift = [System.Collections.Generic.List[string]]::new()
    $vm = Get-VM -Name $Topology.VM.Name -ErrorAction SilentlyContinue

    if (-not $vm -or $vm.State -ne 'Running') {
        $drift.Add("VM '$($Topology.VM.Name)' is not running (state: $(if ($vm) { $vm.State } else { 'not found' }))")
        return [PSCustomObject]@{ Healthy = $false; DriftList = $drift; Timestamp = [DateTime]::UtcNow }
    }

    $vmAdapter = Get-VMNetworkAdapter -VM $vm -Name $Topology.VMNetworkAdapter.Name -ErrorAction SilentlyContinue
    if (-not $vmAdapter) {
        $drift.Add("VM network adapter '$($Topology.VMNetworkAdapter.Name)' no longer exists")
    }
    else {
        if ($vmAdapter.SwitchName -ne $Topology.VMSwitch.Name) {
            $drift.Add("VM adapter now connected to switch '$($vmAdapter.SwitchName)' (was '$($Topology.VMSwitch.Name)')")
        }
        if ((ConvertTo-NormalizedMac $vmAdapter.MacAddress) -ne (ConvertTo-NormalizedMac $Topology.VMNetworkAdapter.MacAddress)) {
            $drift.Add("VM adapter MAC address changed")
        }
        if (-not $vmAdapter.Connected) {
            $drift.Add("VM adapter reports Connected = False")
        }
    }

    [PSCustomObject]@{
        Healthy   = ($drift.Count -eq 0)
        DriftList = $drift
        Timestamp = [DateTime]::UtcNow
    }
}

function Get-QuickLinkStatus {
    param([Parameter(Mandatory)][string]$InterfaceDescription)
    $adapter = Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.InterfaceDescription -eq $InterfaceDescription } | Select-Object -First 1
    if (-not $adapter) { return "Unknown" }
    return [string]$adapter.Status
}
