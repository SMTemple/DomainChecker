# RDAP (Registration Data Access Protocol) Module
# Modern replacement for WHOIS that provides structured JSON data

function Get-RdapBootstrapServer {
    param([string]$Domain)
    
    # Get TLD from domain
    $tld = $Domain.Split('.')[-1]
    
    # IANA maintains RDAP bootstrap service
    $bootstrapUrl = "https://data.iana.org/rdap/dns.json"
    
    try {
        $bootstrap = Invoke-RestMethod -Uri $bootstrapUrl -ErrorAction Stop
        
        # Find the RDAP server for this TLD
        foreach ($service in $bootstrap.services) {
            $tlds = $service[0]
            $servers = $service[1]
            
            if ($tlds -contains $tld) {
                return $servers[0]
            }
        }
    } catch {
        # Fall back to common RDAP servers by TLD operator
        return $null
    }
    
    return $null
}

function Get-RdapData {
    param([string]$Domain)
    
    $result = @{
        Success = $false
        ExpirationDate = $null
        RegistrationDate = $null
        LastChanged = $null
        Registrar = $null
        NameServers = @()
        Status = @()
        Error = $null
    }
    
    try {
        # Try to get RDAP server from bootstrap
        $rdapServer = Get-RdapBootstrapServer -Domain $Domain
        
        if (-not $rdapServer) {
            # For common TLDs, try known RDAP servers
            $tld = $Domain.Split('.')[-1]
            
            # Map of common TLD patterns to RDAP servers
            $knownServers = @{
                # Identity Digital (formerly Donuts) operates many new gTLDs
                'tax' = 'https://rdap.identitydigital.services/rdap'
                'com' = 'https://rdap.verisign.com/com/v1'
                'net' = 'https://rdap.verisign.com/net/v1'
                'org' = 'https://rdap.publicinterestregistry.org/rdap'
                'io' = 'https://rdap.nic.io'
                'app' = 'https://rdap.google.com/rdap'
                'dev' = 'https://rdap.google.com/rdap'
                'ai' = 'https://rdap.nic.ai'
            }
            
            if ($knownServers.ContainsKey($tld)) {
                $rdapServer = $knownServers[$tld]
            } else {
                $result.Error = "RDAP server not found for TLD: .$tld"
                return $result
            }
        }
        
        # Remove trailing slash if present
        $rdapServer = $rdapServer.TrimEnd('/')
        
        # Query RDAP
        $rdapUrl = "$rdapServer/domain/$Domain"
        $rdapResponse = Invoke-RestMethod -Uri $rdapUrl -ErrorAction Stop -TimeoutSec 10
        
        $result.Success = $true
        
        # Extract expiration date
        if ($rdapResponse.events) {
            foreach ($event in $rdapResponse.events) {
                switch ($event.eventAction) {
                    'expiration' {
                        try {
                            $result.ExpirationDate = [DateTime]::Parse($event.eventDate)
                        } catch {
                            # Try alternative parsing
                            $result.ExpirationDate = $event.eventDate
                        }
                    }
                    'registration' {
                        try {
                            $result.RegistrationDate = [DateTime]::Parse($event.eventDate)
                        } catch {
                            $result.RegistrationDate = $event.eventDate
                        }
                    }
                    'last changed' {
                        try {
                            $result.LastChanged = [DateTime]::Parse($event.eventDate)
                        } catch {
                            $result.LastChanged = $event.eventDate
                        }
                    }
                }
            }
        }
        
        # Extract registrar
        if ($rdapResponse.entities) {
            foreach ($entity in $rdapResponse.entities) {
                if ($entity.roles -contains 'registrar') {
                    # Try to get registrar name from vCard
                    if ($entity.vcardArray -and $entity.vcardArray.Count -ge 2) {
                        $vcardProperties = $entity.vcardArray[1]
                        foreach ($prop in $vcardProperties) {
                            if ($prop[0] -eq 'fn') {
                                $result.Registrar = $prop[3]
                                break
                            }
                        }
                    }
                    break
                }
            }
        }
        
        # Extract nameservers
        if ($rdapResponse.nameservers) {
            $result.NameServers = @($rdapResponse.nameservers | ForEach-Object { 
                if ($_.ldhName) { $_.ldhName.ToLower() }
            } | Where-Object { $_ })
        }
        
        # Extract status
        if ($rdapResponse.status) {
            $result.Status = @($rdapResponse.status)
        }
        
    } catch {
        $result.Success = $false
        $result.Error = $_.Exception.Message
    }
    
    return $result
}

function Get-EnhancedWhoisData {
    <#
    .SYNOPSIS
    Get domain registration data using both traditional WHOIS and modern RDAP
    
    .DESCRIPTION
    Tries RDAP first (more structured, reliable), falls back to traditional WHOIS
    #>
    param([string]$Domain)
    
    # Import WHOIS module
    Import-Module Whois -ErrorAction SilentlyContinue
    
    # Try RDAP first
    $rdapData = Get-RdapData -Domain $Domain
    
    # If RDAP succeeds, use it
    if ($rdapData.Success) {
        return [PSCustomObject]@{
            Source = 'RDAP'
            ExpirationDate = $rdapData.ExpirationDate
            RegistrationDate = $rdapData.RegistrationDate
            LastChanged = $rdapData.LastChanged
            Registrar = $rdapData.Registrar
            NameServers = $rdapData.NameServers
            Status = $rdapData.Status
            HasRegistrationData = ($null -ne $rdapData.ExpirationDate -or $null -ne $rdapData.RegistrationDate)
        }
    }
    
    # Fall back to traditional WHOIS
    try {
        $whoisInfo = Get-Whois $Domain -ErrorAction Stop
        
        $nameServers = if ($whoisInfo.PSObject.Properties.Match("NameServers").Count -gt 0 -and $whoisInfo.NameServers) {
            $whoisInfo.NameServers | ForEach-Object { $_.ToLower() }
        } else {
            @()
        }
        
        $registrar = if ($whoisInfo.PSObject.Properties.Match("Registrar").Count -gt 0 -and $whoisInfo.Registrar) {
            $whoisInfo.Registrar
        } else {
            $null
        }
        
        return [PSCustomObject]@{
            Source = 'WHOIS'
            ExpirationDate = $null
            RegistrationDate = $null
            LastChanged = $null
            Registrar = $registrar
            NameServers = $nameServers
            Status = @()
            HasRegistrationData = $false
            RawWhoisData = $whoisInfo
        }
    } catch {
        return [PSCustomObject]@{
            Source = 'None'
            ExpirationDate = $null
            RegistrationDate = $null
            LastChanged = $null
            Registrar = $null
            NameServers = @()
            Status = @()
            HasRegistrationData = $false
            Error = $_.Exception.Message
        }
    }
}

function Get-IpAddressInfo {
    <#
    .SYNOPSIS
    Get IP address ownership information using RDAP
    
    .DESCRIPTION
    Queries Regional Internet Registries (RIRs) to determine IP ownership and hosting provider
    #>
    param([string]$IpAddress)
    
    $result = @{
        Success = $false
        IpAddress = $IpAddress
        Organization = $null
        NetworkName = $null
        Country = $null
        IpRange = $null
        RegistryName = $null
        Error = $null
    }
    
    try {
        # RDAP Bootstrap service for IPv4
        $bootstrapUrl = "https://rdap.db.ripe.net/ip/$IpAddress"
        
        # Try RIPE first (covers many regions), then fall back to ARIN
        $rdapServers = @(
            "https://rdap.db.ripe.net/ip/$IpAddress",  # RIPE NCC (Europe, Middle East, Central Asia)
            "https://rdap.arin.net/registry/ip/$IpAddress",  # ARIN (North America)
            "https://rdap.apnic.net/ip/$IpAddress",  # APNIC (Asia Pacific)
            "https://rdap.lacnic.net/rdap/ip/$IpAddress",  # LACNIC (Latin America)
            "https://rdap.afrinic.net/rdap/ip/$IpAddress"  # AFRINIC (Africa)
        )
        
        $rdapResponse = $null
        $successfulServer = $null
        
        foreach ($server in $rdapServers) {
            try {
                $rdapResponse = Invoke-RestMethod -Uri $server -ErrorAction Stop -TimeoutSec 5
                $successfulServer = $server
                break
            } catch {
                # Try next server
                continue
            }
        }
        
        if (-not $rdapResponse) {
            $result.Error = "No RDAP server responded for this IP"
            return $result
        }
        
        $result.Success = $true
        
        # Extract organization/entity information
        if ($rdapResponse.entities) {
            foreach ($entity in $rdapResponse.entities) {
                # Look for registrant or administrative contact
                if ($entity.roles -contains 'registrant' -or $entity.roles -contains 'administrative') {
                    # Try to get organization name from vCard
                    if ($entity.vcardArray -and $entity.vcardArray.Count -ge 2) {
                        $vcardProperties = $entity.vcardArray[1]
                        foreach ($prop in $vcardProperties) {
                            if ($prop[0] -eq 'fn') {
                                $result.Organization = $prop[3]
                                break
                            } elseif ($prop[0] -eq 'org') {
                                if (-not $result.Organization) {
                                    $result.Organization = $prop[3]
                                }
                            }
                        }
                    }
                    
                    # If we found an organization, stop looking
                    if ($result.Organization) {
                        break
                    }
                }
            }
        }
        
        # Extract network name
        if ($rdapResponse.name) {
            $result.NetworkName = $rdapResponse.name
        }
        
        # Extract country
        if ($rdapResponse.country) {
            $result.Country = $rdapResponse.country
        }
        
        # Extract IP range
        if ($rdapResponse.startAddress -and $rdapResponse.endAddress) {
            $result.IpRange = "$($rdapResponse.startAddress) - $($rdapResponse.endAddress)"
        }
        
        # Determine which registry
        if ($successfulServer) {
            switch -Regex ($successfulServer) {
                'arin\.net' { $result.RegistryName = 'ARIN (North America)' }
                'ripe\.net' { $result.RegistryName = 'RIPE NCC (Europe/Middle East)' }
                'apnic\.net' { $result.RegistryName = 'APNIC (Asia Pacific)' }
                'lacnic\.net' { $result.RegistryName = 'LACNIC (Latin America)' }
                'afrinic\.net' { $result.RegistryName = 'AFRINIC (Africa)' }
                default { $result.RegistryName = 'Unknown Registry' }
            }
        }
        
    } catch {
        $result.Success = $false
        $result.Error = $_.Exception.Message
    }
    
    return $result
}

Export-ModuleMember -Function Get-RdapData, Get-EnhancedWhoisData, Get-IpAddressInfo

