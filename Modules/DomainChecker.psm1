# Import required modules
Import-Module (Join-Path $PSScriptRoot "DnsModule.psm1") -Force
Import-Module (Join-Path $PSScriptRoot "SslModule.psm1") -Force
Import-Module (Join-Path $PSScriptRoot "WhoisModule.psm1") -Force
Import-Module (Join-Path $PSScriptRoot "RdapModule.psm1") -Force
Import-Module (Join-Path $PSScriptRoot "DkimModule.psm1") -Force
Import-Module (Join-Path $PSScriptRoot "DisplayModule.psm1") -Force

# Ensure the Whois module is imported
Import-Module Whois -ErrorAction SilentlyContinue

function Test-Domain {
    param(
        [string[]]$Domains
    )
    
    $results = @()
    $domainCounter = 0
    
    # Start processing display
    Start-Processing
    
    foreach ($Domain in $Domains) {
        Update-Spinner
        
        $Domain = $Domain.Trim()
        $RootDomain = Get-RootDomain -Domain $Domain
        $domainCounter++
        
        # Get MX records first for intelligent selector prediction
        $mxRecords = Get-CachedDnsRecord -Domain $Domain -RecordType "MX"
        $mxSource = "subdomain"
        
        # If no MX records found and this is a subdomain, try the root domain
        if ((-not $mxRecords -or $mxRecords.Count -eq 0) -and $Domain -ne $RootDomain) {
            $mxRecords = Get-CachedDnsRecord -Domain $RootDomain -RecordType "MX"
            $mxSource = "root"
        }
        
        # Get predicted selectors based on MX records
        $predictedSelectors = Get-PredictedSelectors -MxRecords $mxRecords
        
        # Try automatic discovery of selectors
        $discoveredSelectors = Find-DkimSelectors -Domain $Domain -GetDnsRecord ${function:Get-CachedDnsRecord}
        
        # Combine all selectors (standard list + predicted + discovered)
        $allSelectors = Get-DkimSelectors
        $combinedSelectors = ($allSelectors + $predictedSelectors + $discoveredSelectors) | Select-Object -Unique
        
        # Improved DKIM check using the enhanced function
        $dkimValid = $false
        $dkimType = $null
        $dkimContent = $null
        $dkimSelector = $null
        $dkimKeyType = $null
        $dkimKeyLength = 0
        $dkimStructureValid = $false
        $dkimTtl = $null
        
        # Try domain first, then root domain for DKIM
        foreach ($Selector in $combinedSelectors) {
            Update-Spinner
            $dkimResult = Test-DkimRecord -Domain $Domain -Selector $Selector -GetDnsRecord ${function:Get-CachedDnsRecord}
            if ($dkimResult.Valid) {
                $dkimValid = $true
                $dkimType = $dkimResult.Type
                $dkimContent = $dkimResult.Content
                $dkimSelector = $dkimResult.Selector
                $dkimKeyType = $dkimResult.KeyType
                $dkimKeyLength = $dkimResult.KeyLength
                $dkimStructureValid = $dkimResult.StructureValid
                $dkimTtl = $dkimResult.Ttl
                break
            }
        }
        
        # If no DKIM on domain, try root domain (if different)
        if (-not $dkimValid -and $Domain -ne $RootDomain) {
            foreach ($Selector in $combinedSelectors) {
                Update-Spinner
                $dkimResult = Test-DkimRecord -Domain $RootDomain -Selector $Selector -GetDnsRecord ${function:Get-CachedDnsRecord}
                if ($dkimResult.Valid) {
                    $dkimValid = $true
                    $dkimType = $dkimResult.Type
                    $dkimContent = $dkimResult.Content
                    $dkimSelector = $dkimResult.Selector
                    $dkimKeyType = $dkimResult.KeyType 
                    $dkimKeyLength = $dkimResult.KeyLength
                    $dkimStructureValid = $dkimResult.StructureValid
                    $dkimTtl = $dkimResult.Ttl
                    break
                }
            }
        }

        Update-Spinner
        # Check for SPF at the exact domain level
        $spfRecord = Get-CachedDnsRecord -Domain $Domain -RecordType "TXT" | Where-Object {$_.Strings -like "v=spf1*"} | Select-Object -First 1
        $spfContent = if ($spfRecord) { $spfRecord.Strings -join " " } else { $null }
        
        # Validate SPF structure
        $spfStructureValid = $false
        if ($spfContent) {
            # Check for required SPF elements
            $hasVersion = $spfContent -match "^v=spf1\s"
            $hasTerminator = $spfContent -match "(~all|all|-all|\+all|\?all)$"
            $spfStructureValid = $hasVersion -and $hasTerminator
        }
        
        Update-Spinner
        # Try DMARC at the exact domain level first
        $dmarcRecord = Get-CachedDnsRecord -Domain "_dmarc.$Domain" -RecordType "TXT" | Where-Object {$_.Strings -like "v=dmarc1*"} | Select-Object -First 1
        $dmarcContent = if ($dmarcRecord) { $dmarcRecord.Strings -join " " } else { $null }
        $dmarcSource = "subdomain"
        
        # If DMARC not found and this is a subdomain, also check the root domain
        # (This is how DMARC actually works - it falls back to parent domain)
        if (-not $dmarcRecord -and $Domain -ne $RootDomain) {
            $dmarcRecord = Get-CachedDnsRecord -Domain "_dmarc.$RootDomain" -RecordType "TXT" | Where-Object {$_.Strings -like "v=dmarc1*"} | Select-Object -First 1
            if ($dmarcRecord) {
                $dmarcContent = $dmarcRecord.Strings -join " "
                $dmarcSource = "root"
            }
        }
        
        # Validate DMARC structure
        $dmarcStructureValid = $false
        if ($dmarcContent) {
            # Check for required DMARC elements
            $hasVersion = $dmarcContent -match "v=DMARC1"
            $hasPolicy = $dmarcContent -match "p=(none|quarantine|reject)"
            $dmarcStructureValid = $hasVersion -and $hasPolicy
        }
        
        Update-Spinner
        # Check SSL Certificate
        $sslInfo = Get-SslCertificateInfo -Domain $Domain
        
        # Format MX records
        $mxRecordStrings = if ($mxRecords) {
            $prefix = if ($mxSource -eq "root" -and $Domain -ne $RootDomain) { "[from root] " } else { "" }
            # Filter out invalid MX records that have no NameExchange value
            $validMxRecords = $mxRecords | Where-Object { 
                $_.PSObject.Properties.Match("NameExchange").Count -gt 0 -and 
                ![string]::IsNullOrWhiteSpace($_.NameExchange)
            }
            
            if ($validMxRecords.Count -gt 0) {
                $validMxRecords | Sort-Object -Property Preference | ForEach-Object { 
                    "$prefix($($_.Preference)) $($_.NameExchange)" 
                }
            } else {
                @("(none found)")
            }
        } else {
            @("(none found)")
        }
        
        # Validate MX records
        $mxRecordStructureValid = $false
        if ($mxRecordStrings -and $mxRecordStrings[0] -ne "(none found)") {
            # Check if at least one MX record has valid format (priority and hostname)
            $hasValidMX = $false
            foreach ($mx in $mxRecordStrings) {
                # Check for pattern: (priority) hostname
                if ($mx -match '\(\d+\)\s+[a-zA-Z0-9][-a-zA-Z0-9.]*\.[a-zA-Z]{2,}') {
                    $hasValidMX = $true
                    break
                }
            }
            $mxRecordStructureValid = $hasValidMX
        }
        
        # Initialize registration info variables
        $registrationInfo = @{
            ExpirationDate = $null
            DaysUntilExpiry = $null
            RegistrationDate = $null
            HasRegistrationData = $false
        }
        
        try {
            Update-Spinner
            # Use enhanced WHOIS/RDAP lookup (tries RDAP first, falls back to WHOIS)
            $domainData = Get-EnhancedWhoisData -Domain $RootDomain
            
            # Extract registration information from RDAP/WHOIS
            if ($domainData.ExpirationDate) {
                $registrationInfo.ExpirationDate = $domainData.ExpirationDate
                $registrationInfo.HasRegistrationData = $true
                # Calculate days until expiry
                $timespan = $registrationInfo.ExpirationDate - (Get-Date)
                $registrationInfo.DaysUntilExpiry = [math]::Floor($timespan.TotalDays)
            }
            
            if ($domainData.RegistrationDate) {
                $registrationInfo.RegistrationDate = $domainData.RegistrationDate
            }
        
            # Try to get nameservers from RDAP/WHOIS first
            $nsRecordStrings = if ($domainData.NameServers -and $domainData.NameServers.Count -gt 0) {
                $domainData.NameServers
            } else {
                # Fall back to DNS NS lookup if RDAP/WHOIS doesn't provide nameservers
                try {
                    $nsRecords = Resolve-DnsName -Name $RootDomain -Type NS -ErrorAction Stop
                    if ($nsRecords) {
                        $nsRecords | Where-Object { $_.PSObject.Properties.Match("NameHost").Count -gt 0 } | ForEach-Object { $_.NameHost.ToLower() }
                    } else {
                        @("None")
                    }
                } catch {
                    @("None")
                }
            }
        
            # Try to get registrar from RDAP/WHOIS
            $registrar = if ($domainData.Registrar) {
                $domainData.Registrar
            } else {
                # Try to infer registrar from nameservers
                if ($nsRecordStrings -and $nsRecordStrings[0] -ne "None") {
                    $firstNS = $nsRecordStrings[0]
                    switch -Regex ($firstNS) {
                        'domaincontrol\.com' { "GoDaddy" }
                        'cloudflare\.com' { "Cloudflare" }
                        'googledomains\.com|google\.' { "Google Domains" }
                        'awsdns' { "AWS Route53" }
                        'azure' { "Microsoft Azure" }
                        'namecheap' { "Namecheap" }
                        'name\.com' { "Name.com" }
                        'bluehost' { "Bluehost" }
                        'hostgator' { "HostGator" }
                        'hover\.com' { "Hover" }
                        default { "Unknown" }
                    }
                } else {
                    "Unknown"
                }
            }
        }
        catch {
            Write-Host "Error retrieving domain registration info for $Domain $_" -ForegroundColor Red
            # Still try DNS NS lookup as fallback
            try {
                $nsRecords = Resolve-DnsName -Name $RootDomain -Type NS -ErrorAction Stop
                $nsRecordStrings = if ($nsRecords) {
                    $nsRecords | Where-Object { $_.PSObject.Properties.Match("NameHost").Count -gt 0 } | ForEach-Object { $_.NameHost.ToLower() }
                } else {
                    @("None")
                }
            } catch {
                $nsRecordStrings = @("None")
            }
            $registrar = "Unknown"
        }
        
        Update-Spinner
        # Resolve A records for the specific subdomain
        $aRecords = Get-CachedDnsRecord -Domain $Domain -RecordType "A"
        $aRecordStrings = if ($aRecords) {
            $aRecords | ForEach-Object { $_.IPAddress }
        } else {
            @("None")
        }
        
        # Validate A records
        $aRecordStructureValid = $false
        if ($aRecordStrings -and $aRecordStrings[0] -ne "None") {
            # Check if at least one valid IP exists
            $hasValidIP = $false
            foreach ($ip in $aRecordStrings) {
                if ($ip -match '^(\d{1,3}\.){3}\d{1,3}$') {
                    $hasValidIP = $true
                    break
                }
            }
            $aRecordStructureValid = $hasValidIP
        }
        
        Update-Spinner
        # Check for CNAME www record
        $cnameWwwTarget = $null
        $cnameWwwTtl = $null
        $wwwDomain = "www.$Domain"
        try {
            $cnameRecord = Get-CachedDnsRecord -Domain $wwwDomain -RecordType "CNAME"
            if ($cnameRecord) {
                $cnameWwwTarget = $cnameRecord[0].NameHost
                if ($cnameRecord[0].PSObject.Properties['TTL']) {
                    $cnameWwwTtl = $cnameRecord[0].TTL
                }
            }
        } catch {
            # No CNAME record found or error occurred
            $cnameWwwTarget = $null
        }
        
        # Capture TTL information (cached)
        $aTtl = if ($aRecords -and $aRecords[0] -and $aRecords[0].PSObject.Properties['TTL']) { $aRecords[0].TTL } else { $null }
        $mxTtl = if ($mxRecords -and $mxRecords[0] -and $mxRecords[0].PSObject.Properties['TTL']) { $mxRecords[0].TTL } else { $null }
        $spfTtl = if ($spfRecord -and $spfRecord.PSObject.Properties['TTL']) { $spfRecord.TTL } else { $null }
        $dmarcTtl = if ($dmarcRecord -and $dmarcRecord.PSObject.Properties['TTL']) { $dmarcRecord.TTL } else { $null }
        
        # Get authoritative TTL (query authoritative nameserver directly)
        $authSpfTtl = $null
        $authDmarcTtl = $null
        $authATtl = $null
        $authMxTtl = $null
        $authDkimTtl = $null
        $authCnameWwwTtl = $null
        
        # Get the first authoritative nameserver
        if ($nsRecordStrings -and $nsRecordStrings.Count -gt 0 -and $nsRecordStrings[0] -ne "None") {
            $authNS = $nsRecordStrings[0]
            
            try {
                # Query authoritative NS for A record
                $authAResult = Resolve-DnsName -Name $Domain -Type A -Server $authNS -ErrorAction SilentlyContinue
                if ($authAResult -and $authAResult[0].PSObject.Properties['TTL']) {
                    $authATtl = $authAResult[0].TTL
                }
                
                # Query authoritative NS for CNAME www record
                if ($cnameWwwTarget) {
                    $authCnameResult = Resolve-DnsName -Name $wwwDomain -Type CNAME -Server $authNS -ErrorAction SilentlyContinue
                    if ($authCnameResult -and $authCnameResult[0].PSObject.Properties['TTL']) {
                        $authCnameWwwTtl = $authCnameResult[0].TTL
                    }
                }
                
                # Query authoritative NS for MX record
                $authMxResult = Resolve-DnsName -Name $Domain -Type MX -Server $authNS -ErrorAction SilentlyContinue
                if ($authMxResult -and $authMxResult[0].PSObject.Properties['TTL']) {
                    $authMxTtl = $authMxResult[0].TTL
                }
                
                # Query authoritative NS for SPF (TXT) record
                $authSpfResults = Resolve-DnsName -Name $Domain -Type TXT -Server $authNS -ErrorAction SilentlyContinue
                foreach ($authSpfResult in $authSpfResults) {
                    if ($authSpfResult.Type -eq "TXT" -and $authSpfResult.Strings) {
                        $txtContent = $authSpfResult.Strings -join ""
                        if ($txtContent -like "v=spf1*") {
                            if ($authSpfResult.PSObject.Properties['TTL']) {
                                $authSpfTtl = $authSpfResult.TTL
                            }
                            break
                        }
                    }
                }
                
                # Query authoritative NS for DMARC record
                $authDmarcResults = Resolve-DnsName -Name "_dmarc.$Domain" -Type TXT -Server $authNS -ErrorAction SilentlyContinue
                foreach ($authDmarcResult in $authDmarcResults) {
                    if ($authDmarcResult.Type -eq "TXT" -and $authDmarcResult.Strings) {
                        $txtContent = $authDmarcResult.Strings -join ""
                        if ($txtContent -like "v=DMARC1*" -or $txtContent -like "v=dmarc1*") {
                            if ($authDmarcResult.PSObject.Properties['TTL']) {
                                $authDmarcTtl = $authDmarcResult.TTL
                            }
                            break
                        }
                    }
                }
                
                # Query authoritative NS for DKIM record (if we found one)
                if ($dkimValid -and $dkimSelector) {
                    $authDkimResults = Resolve-DnsName -Name "$dkimSelector._domainkey.$Domain" -Type TXT -Server $authNS -ErrorAction SilentlyContinue
                    foreach ($authDkimResult in $authDkimResults) {
                        if ($authDkimResult.Type -eq "TXT" -and $authDkimResult.Strings) {
                            $txtContent = $authDkimResult.Strings -join ""
                            # Check for DKIM records - v=DKIM1 is optional per RFC 6376
                            $hasPublicKey = $txtContent -match "p="
                            $hasKeyTypeTag = $txtContent -match "k="
                            if (($txtContent -like "v=DKIM1*") -or ($hasPublicKey -and $hasKeyTypeTag)) {
                                if ($authDkimResult.PSObject.Properties['TTL']) {
                                    $authDkimTtl = $authDkimResult.TTL
                                }
                                break
                            }
                        }
                    }
                }
            }
            catch {
                # Silently continue if authoritative query fails
            }
        }

        $results += [PSCustomObject]@{
            Index            = $domainCounter
            Domain           = $Domain
            RootDomain       = $RootDomain
            Has_Spf          = if ($spfRecord) { "Yes" } else { "No" }
            Spf_Content      = $spfContent
            Spf_Ttl          = $spfTtl
            Spf_AuthTtl      = $authSpfTtl
            Spf_StructValid  = $spfStructureValid
            Has_Dkim         = if ($dkimValid) { "Yes" } else { "No" }
            Dkim_Type        = $dkimType
            Dkim_Content     = $dkimContent
            Dkim_Selector    = $dkimSelector
            Dkim_KeyType     = $dkimKeyType
            Dkim_KeyLength   = $dkimKeyLength
            Dkim_StructValid = $dkimStructureValid
            Dkim_Ttl         = $dkimTtl
            Dkim_AuthTtl     = $authDkimTtl
            Has_Dmarc        = if ($dmarcRecord) { "Yes" } else { "No" }
            Dmarc_Content    = $dmarcContent
            Dmarc_Source     = $dmarcSource
            Dmarc_Ttl        = $dmarcTtl
            Dmarc_AuthTtl    = $authDmarcTtl
            Dmarc_StructValid = $dmarcStructureValid
            Has_Ssl          = if ($sslInfo.HasSsl) { "Yes" } else { "No" }
            Ssl_Valid        = $sslInfo.IsValid
            Ssl_IssueDate    = $sslInfo.IssueDate
            Ssl_ExpirationDate = $sslInfo.ExpirationDate
            Ssl_DaysUntilExpiry = $sslInfo.DaysUntilExpiry
            Ssl_Issuer       = $sslInfo.Issuer
            Ssl_Error        = $sslInfo.Error
            Reg_ExpirationDate = $registrationInfo.ExpirationDate
            Reg_DaysUntilExpiry = $registrationInfo.DaysUntilExpiry
            Reg_RegistrationDate = $registrationInfo.RegistrationDate
            Reg_HasData      = $registrationInfo.HasRegistrationData
            A_Records        = $aRecordStrings
            A_Ttl            = $aTtl
            A_AuthTtl        = $authATtl
            A_StructValid    = $aRecordStructureValid
            Cname_WwwTarget  = $cnameWwwTarget
            Cname_WwwTtl     = $cnameWwwTtl
            Cname_WwwAuthTtl = $authCnameWwwTtl
            MX_Records       = $mxRecordStrings
            MX_Ttl           = $mxTtl
            MX_AuthTtl       = $authMxTtl
            MX_StructValid   = $mxRecordStructureValid
            NS_Records       = $nsRecordStrings
            Registrar        = $registrar
        }
    }
    
    # Stop processing display
    Stop-Processing
    
    # Calculate column widths
    $domainWidth = [Math]::Max(($results.Domain | Measure-Object -Property Length -Maximum).Maximum, "Domain".Length)
    $rootDomainWidth = [Math]::Max(($results.RootDomain | Measure-Object -Property Length -Maximum).Maximum, "Root Domain".Length)
    $statusWidth = [Math]::Max(4, "DMARC".Length)  # 4 for "Yes"/"No"
    $sslStatusWidth = [Math]::Max(4, "SSL".Length)  # 4 for "Yes"/"No"
    $regStatusWidth = [Math]::Max(4, "REG".Length)  # 4 for registration status
    $aRecordWidth = [Math]::Max(($results.A_Records | ForEach-Object { $_.Length } | Measure-Object -Maximum).Maximum, "A Records".Length)
    
    # Calculate CNAME www width
    $maxCnameWwwLength = ($results | ForEach-Object { 
        if ($_.Cname_WwwTarget) { $_.Cname_WwwTarget.Length } else { 0 }
    } | Measure-Object -Maximum).Maximum
    $cnameWwwWidth = [Math]::Max($maxCnameWwwLength, "CNAME www".Length)
    
    $mxRecordWidth = [Math]::Max(($results.MX_Records | ForEach-Object { $_.Length } | Measure-Object -Maximum).Maximum, "MX Records".Length)
    $nsRecordWidth = [Math]::Max(($results.NS_Records | ForEach-Object { $_.Length } | Measure-Object -Maximum).Maximum, "Nameservers".Length)
    $registrarWidth = [Math]::Max(($results.Registrar | Measure-Object -Property Length -Maximum).Maximum, "Registrar".Length)

    # Add padding between columns
    $padding = 4
    $domainWidth += $padding
    $rootDomainWidth += $padding
    $statusWidth += $padding
    $sslStatusWidth += $padding
    $regStatusWidth += $padding
    $aRecordWidth += $padding
    $cnameWwwWidth += $padding
    $mxRecordWidth += $padding
    $nsRecordWidth += $padding

    # Calculate total width for separators
    $totalWidth = $domainWidth + $rootDomainWidth + $statusWidth * 3 + $sslStatusWidth + $regStatusWidth + $aRecordWidth + $cnameWwwWidth + $mxRecordWidth + $nsRecordWidth + $registrarWidth

    # Output the results
    foreach ($result in $results) {
        Write-DomainResult -result $result -domainWidth $domainWidth -rootDomainWidth $rootDomainWidth -statusWidth $statusWidth -sslStatusWidth $sslStatusWidth -regStatusWidth $regStatusWidth -aRecordWidth $aRecordWidth -cnameWwwWidth $cnameWwwWidth -mxRecordWidth $mxRecordWidth -nsRecordWidth $nsRecordWidth -registrarWidth $registrarWidth -totalWidth $totalWidth
    }

    # Make the results available globally for the Show-Details function
    $global:DomainResults = $results
    
    return $results
}

Export-ModuleMember -Function Test-Domain 