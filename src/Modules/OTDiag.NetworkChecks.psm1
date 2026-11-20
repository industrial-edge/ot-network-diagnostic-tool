#Requires -Version 5.1
Set-StrictMode -Version 2.0

# OTDiag.NetworkChecks.psm1
# Pre-capture host/network health checks: firewall, WFP, static/DHCP addressing,
# DNS client config, TCP snapshots, and basic ARP/route probing.
# Depends on OTDiag.Common.psm1 being imported first.

function Get-FirewallSnapshot {
    param(
        [Parameter(Mandatory)][int]$TargetPort,
        [Parameter(Mandatory)][ValidateSet("TCP", "UDP")][string]$Transport
    )
    $profiles = Get-NetFirewallProfile -ErrorAction SilentlyContinue | Select-Object Name, Enabled, DefaultOutboundAction, DefaultInboundAction
    $blockingRules = @(Get-NetFirewallRule -Enabled True -Action Block -ErrorAction SilentlyContinue | Where-Object {
        $portFilter = $_ | Get-NetFirewallPortFilter -ErrorAction SilentlyContinue
        $portFilter -and $portFilter.Protocol -eq $Transport -and ($portFilter.LocalPort -eq "$TargetPort" -or $portFilter.RemotePort -eq "$TargetPort")
    } | Select-Object DisplayName, Direction, Action)

    [PSCustomObject]@{
        Profiles      = $profiles
        BlockingRules = $blockingRules
        HasBlockingRule = ($blockingRules.Count -gt 0)
    }
}

function Get-WfpDiagnostics {
    param([int]$LookbackMinutes = 10)
    $events = @()
    try {
        $events = Get-WinEvent -FilterHashtable @{
            LogName   = 'Microsoft-Windows-Windows Filtering Platform/Operational'
            StartTime = (Get-Date).AddMinutes(-$LookbackMinutes)
        } -ErrorAction Stop | Select-Object -First 50 TimeCreated, Id, Message
    }
    catch {
        # Operational log likely disabled - not fatal, just report empty.
        $events = @()
    }
    [PSCustomObject]@{
        RecentBlockEvents = $events
        LogAvailable      = ($events.Count -gt 0)
    }
}

function Get-StaticIpValidation {
    param([Parameter(Mandatory)][string]$InterfaceAlias)
    $ipConfig = Get-NetIPAddress -InterfaceAlias $InterfaceAlias -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1
    $ipInterface = Get-NetIPInterface -InterfaceAlias $InterfaceAlias -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1
    [PSCustomObject]@{
        Address   = if ($ipConfig) { $ipConfig.IPAddress } else { $null }
        PrefixLength = if ($ipConfig) { $ipConfig.PrefixLength } else { $null }
        Dhcp      = if ($ipInterface) { $ipInterface.Dhcp } else { $null }
        IsStatic  = if ($ipInterface) { $ipInterface.Dhcp -eq 'Disabled' } else { $null }
    }
}

function Get-DhcpDiagnostic {
    param([Parameter(Mandatory)][string]$InterfaceAlias)
    $config = Get-NetIPConfiguration -InterfaceAlias $InterfaceAlias -ErrorAction SilentlyContinue
    if (-not $config) { return [PSCustomObject]@{ DhcpEnabled = $null; DhcpServer = $null } }
    [PSCustomObject]@{
        DhcpEnabled = ($config.NetAdapter.Status -eq 'Up') -and ($config.IPv4Address -and (Get-NetIPInterface -InterfaceAlias $InterfaceAlias -AddressFamily IPv4 -ErrorAction SilentlyContinue).Dhcp -eq 'Enabled')
        DhcpServer  = (ipconfig /all | Select-String "DHCP Server").ToString().Trim()
    }
}

function Get-DnsClientSnapshot {
    param([Parameter(Mandatory)][string]$InterfaceAlias)
    $servers = Get-DnsClientServerAddress -InterfaceAlias $InterfaceAlias -AddressFamily IPv4 -ErrorAction SilentlyContinue
    [PSCustomObject]@{
        Servers = @($servers.ServerAddresses)
    }
}

function Get-TcpConnectionSnapshot {
    param(
        [string]$RemoteAddress,
        [int]$RemotePort
    )
    $filter = @{}
    if ($RemoteAddress) { $filter["RemoteAddress"] = $RemoteAddress }
    if ($RemotePort) { $filter["RemotePort"] = $RemotePort }
    $connections = Get-NetTCPConnection @filter -ErrorAction SilentlyContinue |
        Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, State
    [PSCustomObject]@{
        Connections     = $connections
        EstablishedCount = @($connections | Where-Object { $_.State -eq 'Established' }).Count
    }
}

function Get-NetshNetworkDiagnostics {
    param([Parameter(Mandatory)][string]$InterfaceAlias)
    $adapter = Get-NetAdapterAdvancedProperty -Name $InterfaceAlias -ErrorAction SilentlyContinue
    $mtu = (Get-NetIPInterface -InterfaceAlias $InterfaceAlias -AddressFamily IPv4 -ErrorAction SilentlyContinue).NlMtu
    $globalTcp = netsh interface tcp show global 2>$null
    [PSCustomObject]@{
        Mtu             = $mtu
        AutotuningLevel = ($globalTcp | Select-String "Receive Window Auto-Tuning Level").ToString().Trim()
        ChecksumOffload = @($adapter | Where-Object { $_.DisplayName -match 'Checksum Offload' } | Select-Object DisplayName, DisplayValue)
    }
}

function Test-ArpReachability {
    param([Parameter(Mandatory)][string]$TargetAddress)
    # Force a fresh resolution attempt, then inspect the neighbor cache entry.
    Test-Connection -ComputerName $TargetAddress -Count 1 -Quiet -ErrorAction SilentlyContinue | Out-Null
    $neighbor = Get-NetNeighbor -IPAddress $TargetAddress -ErrorAction SilentlyContinue | Select-Object -First 1
    [PSCustomObject]@{
        TargetAddress = $TargetAddress
        State         = if ($neighbor) { $neighbor.State } else { "Unreachable" }
        MacAddress    = if ($neighbor) { $neighbor.LinkLayerAddress } else { $null }
        Reachable     = ($neighbor -and $neighbor.State -in @('Reachable', 'Stale', 'Permanent'))
    }
}

function Get-HostProbeRoute {
    param([Parameter(Mandatory)][string]$TargetAddress)
    $route = Find-NetRoute -RemoteIPAddress $TargetAddress -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $route) { return $null }
    [PSCustomObject]@{
        InterfaceAlias = $route.InterfaceAlias
        NextHop        = $route.NextHop
    }
}

function Test-BoundTcpEndpoint {
    param(
        [Parameter(Mandatory)][string]$TargetAddress,
        [Parameter(Mandatory)][int]$Port,
        [int]$TimeoutMs = 2000
    )
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $async = $client.BeginConnect($TargetAddress, $Port, $null, $null)
        $completed = $async.AsyncWaitHandle.WaitOne($TimeoutMs)
        if (-not $completed) {
            return [PSCustomObject]@{ Connected = $false; Result = "Timeout" }
        }
        $client.EndConnect($async)
        return [PSCustomObject]@{ Connected = $true; Result = "Connected" }
    }
    catch {
        return [PSCustomObject]@{ Connected = $false; Result = $_.Exception.InnerException.Message }
    }
    finally {
        $client.Close()
    }
}
