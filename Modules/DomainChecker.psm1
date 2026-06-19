# Import required modules
Import-Module (Join-Path $PSScriptRoot "DnsModule.psm1") -Force
Import-Module (Join-Path $PSScriptRoot "SslModule.psm1") -Force
Import-Module (Join-Path $PSScriptRoot "WhoisModule.psm1") -Force
Import-Module (Join-Path $PSScriptRoot "RdapModule.psm1") -Force
Import-Module (Join-Path $PSScriptRoot "DkimModule.psm1") -Force
Import-Module (Join-Path $PSScriptRoot "DisplayModule.psm1") -Force

# Ensure the Whois module is imported
Import-Module Whois -ErrorAction SilentlyContinue

# Number of progress steps reported per domain (keep in sync with the Step-Progress calls below)
$script:PhasesPerDomain = 8

function Test-Domain {
    param(
        [string[]]$Domains
    )

    $results = @()
    $domainCounter = 0

    # Start the progress bar (total steps = domains x phases-per-domain)
    Start-Progress -Total ($Domains.Count * $script:PhasesPerDomain)

    foreach ($Domain in $Domains) {
        $Domain = $Domain.Trim()
        $RootDomain = Get-RootDomain -Domain $Domain
        $domainCounter++

        Step-Progress -Domain $Domain -Phase "resolve"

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

        # ============================================================
        # DKIM — parallel selector scan
        #
        # The old implementation probed ~41 selectors sequentially
        # (one blocking DNS query each), then repeated the whole list
        # against the root domain. On a domain with no DKIM that was
        # ~16s of dead time. We now do a cheap PRESENCE scan of every
        # candidate selector in parallel, then run the authoritative
        # Test-DkimRecord parser (full key-type / length / structure /
        # TTL extraction) only on the selectors that actually responded,
        # in the original priority order. Detection results are
        # unchanged; only the wall-clock cost is.
        # ============================================================
        $dkimValid = $false
        $dkimType = $null
        $dkimContent = $null
        $dkimSelector = $null
        $dkimKeyType = $null
        $dkimKeyLength = 0
        $dkimStructureValid = $false
        $dkimTtl = $null
        $dkimFoundDomain = $Domain   # domain the DKIM key was actually found on (may be the root)

        # Candidate list (priority order): standard list, then MX-predicted,
        # then the common discovery words. Superset of the previous logic.
        $allSelectors = Get-DkimSelectors
        $commonWords  = @('mail', 'email', 'dkim', 'key', 'selector', 'domainkey')
        $orderedSelectors = ($allSelectors + $predictedSelectors + $commonWords) | Select-Object -Unique

        # Probe the exact domain first, then fall back to the root domain
        $scanTargets = @($Domain)
        if ($Domain -ne $RootDomain) { $scanTargets += $RootDomain }

        Step-Progress -Domain $Domain -Phase "dkim"

        foreach ($scanDomain in $scanTargets) {
            if ($dkimValid) { break }

            # --- parallel presence scan (built-in Resolve-DnsName only; no module import per runspace) ---
            $hits = $orderedSelectors | ForEach-Object -ThrottleLimit 16 -Parallel {
                $sel = $_
                $name = "$sel._domainkey.$using:scanDomain"
                $found = $false

                $txt = Resolve-DnsName -Name $name -Type TXT -ErrorAction SilentlyContinue
                foreach ($t in $txt) {
                    if ($t.Strings) {
                        $c = ($t.Strings -join ' ')
                        # Lenient on purpose: anything that could be a DKIM record
                        # (has a public key or the version tag). The real parser decides validity.
                        if ($c -match 'p=' -or $c -match 'v=DKIM1') { $found = $true; break }
                    }
                }
                if (-not $found) {
                    $cn = Resolve-DnsName -Name $name -Type CNAME -ErrorAction SilentlyContinue
                    foreach ($c in $cn) {
                        if ($c.PSObject.Properties.Match('NameHost').Count -gt 0 -and ![string]::IsNullOrWhiteSpace($c.NameHost)) {
                            $found = $true; break
                        }
                    }
                }
                if ($found) { $sel }
            }

            if ($hits) {
                $hitSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
                foreach ($h in $hits) { [void]$hitSet.Add($h) }

                # Validate hits in the original priority order; take the first that the real parser accepts.
                foreach ($sel in $orderedSelectors) {
                    if (-not $hitSet.Contains($sel)) { continue }
                    $dkimResult = Test-DkimRecord -Domain $scanDomain -Selector $sel -GetDnsRecord ${function:Get-CachedDnsRecord}
                    if ($dkimResult.Valid) {
                        $dkimValid = $true
                        $dkimType = $dkimResult.Type
                        $dkimContent = $dkimResult.Content
                        $dkimSelector = $dkimResult.Selector
                        $dkimKeyType = $dkimResult.KeyType
                        $dkimKeyLength = $dkimResult.KeyLength
                        $dkimStructureValid = $dkimResult.StructureValid
                        $dkimTtl = $dkimResult.Ttl
                        $dkimFoundDomain = $scanDomain
                        break
                    }
                }
            }
        }

        Step-Progress -Domain $Domain -Phase "spf"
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

        Step-Progress -Domain $Domain -Phase "dmarc"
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

        Step-Progress -Domain $Domain -Phase "ssl"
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

        Step-Progress -Domain $Domain -Phase "whois"
        try {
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

        Step-Progress -Domain $Domain -Phase "records"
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

        Step-Progress -Domain $Domain -Phase "auth-ttl"
        # Get the first authoritative nameserver
        if ($nsRecordStrings -and $nsRecordStrings.Count -gt 0 -and $nsRecordStrings[0] -ne "None") {
            $authNS = $nsRecordStrings[0]

            try {
                # Build the list of authoritative queries to run, then run them in parallel.
                # (Previously these 5-6 queries ran sequentially, ~0.4-0.8s each.)
                $authJobs = [System.Collections.ArrayList]@()
                [void]$authJobs.Add(@{ Key = 'A';     Name = $Domain;          Type = 'A' })
                [void]$authJobs.Add(@{ Key = 'MX';    Name = $Domain;          Type = 'MX' })
                [void]$authJobs.Add(@{ Key = 'SPF';   Name = $Domain;          Type = 'TXT' })
                [void]$authJobs.Add(@{ Key = 'DMARC'; Name = "_dmarc.$Domain";  Type = 'TXT' })
                if ($cnameWwwTarget) {
                    [void]$authJobs.Add(@{ Key = 'CNAME'; Name = $wwwDomain;    Type = 'CNAME' })
                }
                if ($dkimValid -and $dkimSelector) {
                    [void]$authJobs.Add(@{ Key = 'DKIM'; Name = "$dkimSelector._domainkey.$dkimFoundDomain"; Type = 'TXT' })
                }

                $authOut = $authJobs | ForEach-Object -ThrottleLimit 8 -Parallel {
                    $j = $_
                    $res = Resolve-DnsName -Name $j.Name -Type $j.Type -Server $using:authNS -ErrorAction SilentlyContinue
                    [pscustomobject]@{ Key = $j.Key; Records = $res }
                }

                foreach ($o in $authOut) {
                    switch ($o.Key) {
                        'A' {
                            if ($o.Records -and $o.Records[0].PSObject.Properties['TTL']) { $authATtl = $o.Records[0].TTL }
                        }
                        'MX' {
                            if ($o.Records -and $o.Records[0].PSObject.Properties['TTL']) { $authMxTtl = $o.Records[0].TTL }
                        }
                        'CNAME' {
                            if ($o.Records -and $o.Records[0].PSObject.Properties['TTL']) { $authCnameWwwTtl = $o.Records[0].TTL }
                        }
                        'SPF' {
                            foreach ($r in $o.Records) {
                                if ($r.Type -eq "TXT" -and $r.Strings) {
                                    if ((($r.Strings -join "")) -like "v=spf1*") {
                                        if ($r.PSObject.Properties['TTL']) { $authSpfTtl = $r.TTL }
                                        break
                                    }
                                }
                            }
                        }
                        'DMARC' {
                            foreach ($r in $o.Records) {
                                if ($r.Type -eq "TXT" -and $r.Strings) {
                                    $txtContent = $r.Strings -join ""
                                    if ($txtContent -like "v=DMARC1*" -or $txtContent -like "v=dmarc1*") {
                                        if ($r.PSObject.Properties['TTL']) { $authDmarcTtl = $r.TTL }
                                        break
                                    }
                                }
                            }
                        }
                        'DKIM' {
                            foreach ($r in $o.Records) {
                                if ($r.Type -eq "TXT" -and $r.Strings) {
                                    $txtContent = $r.Strings -join ""
                                    $hasPublicKey = $txtContent -match "p="
                                    $hasKeyTypeTag = $txtContent -match "k="
                                    if (($txtContent -like "v=DKIM1*") -or ($hasPublicKey -and $hasKeyTypeTag)) {
                                        if ($r.PSObject.Properties['TTL']) { $authDkimTtl = $r.TTL }
                                        break
                                    }
                                }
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

    # Stop the progress bar
    Complete-Progress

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
