param(
    [string[]]$Domains
)

# Helper function to format TTL in human-readable format (define before importing modules)
function global:Format-Ttl {
    param([int]$Seconds)
    
    if ($Seconds -lt 60) {
        return "$Seconds seconds"
    }
    elseif ($Seconds -lt 3600) {
        $minutes = [math]::Round($Seconds / 60, 1)
        return "$Seconds seconds ($minutes min)"
    }
    elseif ($Seconds -lt 86400) {
        $hours = [math]::Round($Seconds / 3600, 1)
        return "$Seconds seconds ($hours hrs)"
    }
    else {
        $days = [math]::Round($Seconds / 86400, 1)
        return "$Seconds seconds ($days days)"
    }
}

# Import the main DomainChecker module
Import-Module (Join-Path $PSScriptRoot "Modules\DomainChecker.psm1") -Force

# Import the DisplayModule to make global functions available
Import-Module (Join-Path $PSScriptRoot "Modules\DisplayModule.psm1") -Force

# Import the RdapModule to make IP lookup function available
Import-Module (Join-Path $PSScriptRoot "Modules\RdapModule.psm1") -Force

# Run the domain check
$results = Test-Domain -Domains $Domains

# Make the global functions available in the current session
function global:Show-Details {
    param([int]$Number)
    
    $domainResult = $global:DomainResults | Where-Object { $_.Index -eq $Number }
    if (-not $domainResult) {
        Write-Host "Domain #$Number not found in results." -ForegroundColor Red
        return
    }
    
    Write-Host "`n=== Detailed Information for $($domainResult.Domain) ===" -ForegroundColor Yellow
    
    # ========== REAL-TIME DNS QUERIES ==========
    # Re-query DNS records to get current cached TTL values
    $currentSpfTtl = $null
    $currentDkimTtl = $null
    $currentDmarcTtl = $null
    $currentATtl = $null
    $currentMxTtl = $null
    
    # Query current SPF TTL
    if ($domainResult.Has_Spf -eq "Yes") {
        $spfQuery = Resolve-DnsName -Name $domainResult.Domain -Type TXT -ErrorAction SilentlyContinue | Where-Object {$_.Strings -like "v=spf1*"} | Select-Object -First 1
        if ($spfQuery -and $spfQuery.PSObject.Properties['TTL']) {
            $currentSpfTtl = $spfQuery.TTL
        }
    }
    
    # Query current DKIM TTL
    if ($domainResult.Has_Dkim -eq "Yes" -and $domainResult.Dkim_Selector) {
        $dkimQuery = Resolve-DnsName -Name "$($domainResult.Dkim_Selector)._domainkey.$($domainResult.Domain)" -Type TXT -ErrorAction SilentlyContinue | Where-Object {$_.Strings -like "v=DKIM1*"} | Select-Object -First 1
        if ($dkimQuery -and $dkimQuery.PSObject.Properties['TTL']) {
            $currentDkimTtl = $dkimQuery.TTL
        }
    }
    
    # Query current DMARC TTL
    if ($domainResult.Has_Dmarc -eq "Yes") {
        $dmarcQueryDomain = if ($domainResult.Dmarc_Source -eq "root") { $domainResult.RootDomain } else { $domainResult.Domain }
        $dmarcQuery = Resolve-DnsName -Name "_dmarc.$dmarcQueryDomain" -Type TXT -ErrorAction SilentlyContinue | Where-Object {$_.Strings -like "v=DMARC1*" -or $_.Strings -like "v=dmarc1*"} | Select-Object -First 1
        if ($dmarcQuery -and $dmarcQuery.PSObject.Properties['TTL']) {
            $currentDmarcTtl = $dmarcQuery.TTL
        }
    }
    
    # Query current A record TTL
    if ($domainResult.A_Records.Count -gt 0 -and $domainResult.A_Records[0] -ne "None") {
        $aQuery = Resolve-DnsName -Name $domainResult.Domain -Type A -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($aQuery -and $aQuery.PSObject.Properties['TTL']) {
            $currentATtl = $aQuery.TTL
        }
    }
    
    # Query current MX record TTL
    if ($domainResult.MX_Records.Count -gt 0 -and $domainResult.MX_Records[0] -ne "(none found)") {
        $mxQuery = Resolve-DnsName -Name $domainResult.Domain -Type MX -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($mxQuery -and $mxQuery.PSObject.Properties['TTL']) {
            $currentMxTtl = $mxQuery.TTL
        }
    }
    
    # ========== DNS RECORDS SECTION ==========
    Write-Host "`n--- DNS Records ---" -ForegroundColor Cyan
    
    # Display SPF record content if exists
    if ($domainResult.Has_Spf -eq "Yes" -and $domainResult.Spf_Content) {
        Write-Host "SPF Record:" -ForegroundColor Green
        
        Write-Host "  Name: " -NoNewline -ForegroundColor DarkGray
        Write-Host $domainResult.Domain -ForegroundColor White
        
        Write-Host "  Value: " -NoNewline -ForegroundColor DarkGray
        $content = $domainResult.Spf_Content
        $companyIP = "23.235.195.246"
        # Pattern matches ip4: followed by the IP, optionally with CIDR notation
        $pattern = "ip4:\s*$([regex]::Escape($companyIP))(/\d+)?"
        
        # Check if SPF record contains the company IP with ip4: prefix
        if ($content -match $pattern) {
            $lastIndex = 0
            
            # Find all occurrences of the pattern
            $regex = [regex]::new($pattern)
            $matches = $regex.Matches($content)
            
            foreach ($match in $matches) {
                # Write text before the match
                if (($match.Index - $lastIndex) -gt 0) {
                    Write-Host $content.Substring($lastIndex, $match.Index - $lastIndex) -ForegroundColor DarkGray -NoNewline
                }
                
                # Write the match itself (ip4:IP or ip4:IP/CIDR)
                Write-Host $match.Value -ForegroundColor Yellow -NoNewline
                
                $lastIndex = $match.Index + $match.Length
            }
            
            # Write the remaining text after the last match
            if ($lastIndex -lt $content.Length) {
                Write-Host $content.Substring($lastIndex) -ForegroundColor DarkGray
            } else {
                Write-Host ""  # Just end the line if there's no remaining text
            }
            
            # Add validation message
            Write-Host "         " -NoNewline
            Write-Host "Epic Web Host Detected" -ForegroundColor Green
        } else {
            # No company IP found, display normally
            Write-Host $content -ForegroundColor DarkGray
        }
        
        # Display TTL
        Write-Host "  TTL: " -NoNewline -ForegroundColor DarkGray
        if ($null -ne $currentSpfTtl) {
            Write-Host (Format-Ttl $currentSpfTtl) -NoNewline -ForegroundColor White
            if ($null -ne $domainResult.Spf_AuthTtl) {
                Write-Host " [Set: " -NoNewline -ForegroundColor DarkGray
                Write-Host (Format-Ttl $domainResult.Spf_AuthTtl) -NoNewline -ForegroundColor Cyan
                Write-Host "]" -ForegroundColor DarkGray
            } else {
                Write-Host ""
            }
        } else {
            Write-Host "N/A" -ForegroundColor Gray
        }
        
        # Structure validation
        Write-Host "  Valid Structure: " -NoNewline -ForegroundColor DarkGray
        if ($domainResult.Spf_StructValid) {
            Write-Host "Yes" -ForegroundColor Green
        } else {
            Write-Host "No - Missing terminator or invalid format" -ForegroundColor Yellow
        }
        Write-Host ""
    } else {
        Write-Host "SPF Record: " -ForegroundColor Green -NoNewline
        Write-Host "None found" -ForegroundColor Gray
        Write-Host ""
    }

    # Display DKIM record content if exists
    if ($domainResult.Has_Dkim -eq "Yes") {
        Write-Host "DKIM Record:" -ForegroundColor Green
        
        Write-Host "  Name: " -NoNewline -ForegroundColor DarkGray
        Write-Host "$($domainResult.Dkim_Selector)._domainkey.$($domainResult.Domain)" -ForegroundColor White
        
        Write-Host "  Value: " -NoNewline -ForegroundColor DarkGray
        if ($domainResult.Dkim_Type -eq "CNAME") {
            Write-Host "(CNAME) -> $($domainResult.Dkim_Content)" -ForegroundColor DarkGray
        } else {
            # Truncate TXT content if it's too long
            $content = $domainResult.Dkim_Content
            if ($content.Length -gt 80) {
                $content = $content.Substring(0, 77) + "..."
            }
            Write-Host $content -ForegroundColor DarkGray
        }
        
        # Key information
        if ($domainResult.Dkim_KeyType -or $domainResult.Dkim_KeyLength -gt 0) {
            Write-Host "         " -NoNewline
            if ($domainResult.Dkim_KeyType) {
                Write-Host "Key Type: " -NoNewline -ForegroundColor DarkGray
                Write-Host $domainResult.Dkim_KeyType -NoNewline -ForegroundColor White
            }
            if ($domainResult.Dkim_KeyLength -gt 0) {
                if ($domainResult.Dkim_KeyType) {
                    Write-Host ", " -NoNewline
                }
                Write-Host "Key Length: ~" -NoNewline -ForegroundColor DarkGray
                Write-Host "$($domainResult.Dkim_KeyLength) bits" -ForegroundColor White
            } else {
                Write-Host ""
            }
        }
        
        # Display TTL
        Write-Host "  TTL: " -NoNewline -ForegroundColor DarkGray
        if ($null -ne $currentDkimTtl) {
            Write-Host (Format-Ttl $currentDkimTtl) -NoNewline -ForegroundColor White
            if ($null -ne $domainResult.Dkim_AuthTtl) {
                Write-Host " [Set: " -NoNewline -ForegroundColor DarkGray
                Write-Host (Format-Ttl $domainResult.Dkim_AuthTtl) -NoNewline -ForegroundColor Cyan
                Write-Host "]" -ForegroundColor DarkGray
            } else {
                Write-Host ""
            }
        } else {
            Write-Host "N/A" -ForegroundColor Gray
        }
        
        # Structure validation
        Write-Host "  Valid Structure: " -NoNewline -ForegroundColor DarkGray
        if ($domainResult.Dkim_StructValid) {
            Write-Host "Yes" -ForegroundColor Green
        } else {
            Write-Host "No - Missing required fields" -ForegroundColor Yellow
        }
        Write-Host ""
    } else {
        Write-Host "DKIM Record: " -ForegroundColor Green -NoNewline
        Write-Host "None found" -ForegroundColor Gray
        Write-Host ""
    }

    # Display DMARC record content if exists
    if ($domainResult.Has_Dmarc -eq "Yes" -and $domainResult.Dmarc_Content) {
        Write-Host "DMARC Record:" -ForegroundColor Green
        
        Write-Host "  Name: " -NoNewline -ForegroundColor DarkGray
        if ($domainResult.Dmarc_Source -eq "root" -and $domainResult.Domain -ne $domainResult.RootDomain) {
            Write-Host "_dmarc.$($domainResult.RootDomain) [from root]" -ForegroundColor White
        } else {
            Write-Host "_dmarc.$($domainResult.Domain)" -ForegroundColor White
        }
        
        Write-Host "  Value: " -NoNewline -ForegroundColor DarkGray
        Write-Host $domainResult.Dmarc_Content -ForegroundColor DarkGray
        
        # Extract and display DMARC policy info
        if ($domainResult.Dmarc_Content -match "p=([^;]+)") {
            $policy = $matches[1]
            Write-Host "         " -NoNewline
            Write-Host "Policy: " -NoNewline -ForegroundColor DarkGray
            
            $policyColor = switch ($policy) {
                "reject" { "Green" }
                "quarantine" { "Yellow" }
                "none" { "Red" }
                default { "White" }
            }
            
            Write-Host $policy -ForegroundColor $policyColor
        }
        
        # Display TTL
        Write-Host "  TTL: " -NoNewline -ForegroundColor DarkGray
        if ($null -ne $currentDmarcTtl) {
            Write-Host (Format-Ttl $currentDmarcTtl) -NoNewline -ForegroundColor White
            if ($null -ne $domainResult.Dmarc_AuthTtl) {
                Write-Host " [Set: " -NoNewline -ForegroundColor DarkGray
                Write-Host (Format-Ttl $domainResult.Dmarc_AuthTtl) -NoNewline -ForegroundColor Cyan
                Write-Host "]" -ForegroundColor DarkGray
            } else {
                Write-Host ""
            }
        } else {
            Write-Host "N/A" -ForegroundColor Gray
        }
        
        # Structure validation
        Write-Host "  Valid Structure: " -NoNewline -ForegroundColor DarkGray
        if ($domainResult.Dmarc_StructValid) {
            Write-Host "Yes" -ForegroundColor Green
        } else {
            Write-Host "No - Missing required policy" -ForegroundColor Yellow
        }
        Write-Host ""
    } else {
        Write-Host "DMARC Record: " -ForegroundColor Green -NoNewline
        Write-Host "None found" -ForegroundColor Gray
        Write-Host ""
    }

    # Display A Records
    if ($domainResult.A_Records.Count -gt 0 -and $domainResult.A_Records[0] -ne "None") {
        Write-Host "A Records:" -ForegroundColor Green
        
        Write-Host "  Name: " -NoNewline -ForegroundColor DarkGray
        Write-Host $domainResult.Domain -ForegroundColor White
        
        Write-Host "  Value: " -NoNewline -ForegroundColor DarkGray
        $firstRecord = $true
        foreach ($aRecord in $domainResult.A_Records) {
            if ($null -ne $aRecord -and ![string]::IsNullOrWhiteSpace($aRecord)) {
                if (-not $firstRecord) {
                    Write-Host "         " -NoNewline
                }
                Write-Host $aRecord -ForegroundColor Yellow
                $firstRecord = $false
            }
        }
        
        # Display TTL
        Write-Host "  TTL: " -NoNewline -ForegroundColor DarkGray
        if ($null -ne $currentATtl) {
            Write-Host (Format-Ttl $currentATtl) -NoNewline -ForegroundColor White
            if ($null -ne $domainResult.A_AuthTtl) {
                Write-Host " [Set: " -NoNewline -ForegroundColor DarkGray
                Write-Host (Format-Ttl $domainResult.A_AuthTtl) -NoNewline -ForegroundColor Cyan
                Write-Host "]" -ForegroundColor DarkGray
            } else {
                Write-Host ""
            }
        } else {
            Write-Host "N/A" -ForegroundColor Gray
        }
        
        # Structure validation
        Write-Host "  Valid Structure: " -NoNewline -ForegroundColor DarkGray
        if ($domainResult.A_StructValid) {
            Write-Host "Yes" -ForegroundColor Green
        } else {
            Write-Host "No - Invalid IP format" -ForegroundColor Yellow
        }
        
        # IP Address Ownership Information (right after A Records)
        Write-Host ""
        foreach ($aRecord in $domainResult.A_Records) {
            if ($null -ne $aRecord -and ![string]::IsNullOrWhiteSpace($aRecord)) {
                $ip = $aRecord.Trim()
                
                Write-Host "  IP Ownership ($ip):" -ForegroundColor Green
                Write-Host "         " -NoNewline
                Write-Host "Querying..." -ForegroundColor DarkGray -NoNewline
                
                $ipInfo = Get-IpAddressInfo -IpAddress $ip
                
                # Clear the "Querying..." line
                Write-Host "`r         " -NoNewline
                
                if ($ipInfo.Success) {
                    if ($ipInfo.Organization) {
                        Write-Host "Owner: " -NoNewline -ForegroundColor DarkGray
                        Write-Host $ipInfo.Organization -ForegroundColor White
                    } else {
                        Write-Host "Owner: Unknown" -ForegroundColor Gray
                    }
                    
                    if ($ipInfo.NetworkName) {
                        Write-Host "         Network: " -NoNewline -ForegroundColor DarkGray
                        Write-Host $ipInfo.NetworkName -ForegroundColor White
                    }
                    
                    if ($ipInfo.IpRange) {
                        Write-Host "         Range: " -NoNewline -ForegroundColor DarkGray
                        Write-Host $ipInfo.IpRange -ForegroundColor White
                    }
                    
                    if ($ipInfo.Country) {
                        Write-Host "         Country: " -NoNewline -ForegroundColor DarkGray
                        Write-Host $ipInfo.Country -ForegroundColor White
                    }
                    
                    if ($ipInfo.RegistryName) {
                        Write-Host "         Registry: " -NoNewline -ForegroundColor DarkGray
                        Write-Host $ipInfo.RegistryName -ForegroundColor Cyan
                    }
                } else {
                    Write-Host "Error: " -NoNewline -ForegroundColor DarkGray
                    Write-Host $ipInfo.Error -ForegroundColor Red
                }
                Write-Host ""
            }
        }
    } else {
        Write-Host "A Records: " -ForegroundColor Green -NoNewline
        Write-Host "None" -ForegroundColor Gray
        Write-Host ""
    }

    # Display CNAME www Record
    Write-Host "CNAME www:" -ForegroundColor Green
    
    if ($null -ne $domainResult.Cname_WwwTarget -and ![string]::IsNullOrWhiteSpace($domainResult.Cname_WwwTarget)) {
        Write-Host "  Name: " -NoNewline -ForegroundColor DarkGray
        Write-Host "www.$($domainResult.Domain)" -ForegroundColor White
        
        Write-Host "  Value: " -NoNewline -ForegroundColor DarkGray
        Write-Host $domainResult.Cname_WwwTarget -ForegroundColor DarkCyan
        
        # Query current CNAME www TTL
        $currentCnameWwwTtl = $null
        $wwwDomain = "www.$($domainResult.Domain)"
        try {
            $cnameQuery = Resolve-DnsName -Name $wwwDomain -Type CNAME -ErrorAction SilentlyContinue
            if ($cnameQuery -and $cnameQuery.PSObject.Properties['TTL']) {
                $currentCnameWwwTtl = $cnameQuery.TTL
            }
        } catch {
            # Silently continue
        }
        
        # Display TTL
        Write-Host "  TTL: " -NoNewline -ForegroundColor DarkGray
        if ($null -ne $currentCnameWwwTtl) {
            Write-Host (Format-Ttl $currentCnameWwwTtl) -NoNewline -ForegroundColor White
            if ($null -ne $domainResult.Cname_WwwAuthTtl) {
                Write-Host " [Set: " -NoNewline -ForegroundColor DarkGray
                Write-Host (Format-Ttl $domainResult.Cname_WwwAuthTtl) -NoNewline -ForegroundColor Cyan
                Write-Host "]" -ForegroundColor DarkGray
            } else {
                Write-Host ""
            }
        } else {
            Write-Host "N/A" -ForegroundColor Gray
        }
        Write-Host ""
    } else {
        Write-Host "  Not configured" -ForegroundColor Gray
        Write-Host ""
    }
    
    # Display MX Records
    if ($domainResult.MX_Records.Count -gt 0 -and $domainResult.MX_Records[0] -ne "(none found)") {
        Write-Host "MX Records:" -ForegroundColor Green
        
        Write-Host "  Name: " -NoNewline -ForegroundColor DarkGray
        Write-Host $domainResult.Domain -ForegroundColor White
        
        Write-Host "  Value: " -NoNewline -ForegroundColor DarkGray
        $firstRecord = $true
        foreach ($mxRecord in $domainResult.MX_Records) {
            if ($null -ne $mxRecord -and ![string]::IsNullOrWhiteSpace($mxRecord)) {
                if (-not $firstRecord) {
                    Write-Host "         " -NoNewline
                }
                Write-Host $mxRecord -ForegroundColor Cyan
                $firstRecord = $false
            }
        }
        
        # Display TTL
        Write-Host "  TTL: " -NoNewline -ForegroundColor DarkGray
        if ($null -ne $currentMxTtl) {
            Write-Host (Format-Ttl $currentMxTtl) -NoNewline -ForegroundColor White
            if ($null -ne $domainResult.MX_AuthTtl) {
                Write-Host " [Set: " -NoNewline -ForegroundColor DarkGray
                Write-Host (Format-Ttl $domainResult.MX_AuthTtl) -NoNewline -ForegroundColor Cyan
                Write-Host "]" -ForegroundColor DarkGray
            } else {
                Write-Host ""
            }
        } else {
            Write-Host "N/A" -ForegroundColor Gray
        }
        
        # Structure validation
        Write-Host "  Valid Structure: " -NoNewline -ForegroundColor DarkGray
        if ($domainResult.MX_StructValid) {
            Write-Host "Yes" -ForegroundColor Green
        } else {
            Write-Host "No - Invalid MX format or missing hostname" -ForegroundColor Yellow
        }
        Write-Host ""
    } else {
        Write-Host "MX Records: " -ForegroundColor Green -NoNewline
        Write-Host "(none found)" -ForegroundColor Gray
        Write-Host ""
    }

    # ========== SSL / DOMAIN / HOSTING SECTION ==========
    Write-Host "`n--- SSL / Domain / Hosting ---" -ForegroundColor Cyan
    
    # Display SSL Certificate information
    Write-Host "SSL Certificate: " -ForegroundColor Green -NoNewline
    
    if ($domainResult.Has_Ssl -eq "Yes") {
        # Determine SSL status color
        $sslStatusColor = "Green"
        $sslStatus = "Valid"
        
        if ($domainResult.Ssl_DaysUntilExpiry -lt 0) {
            $sslStatusColor = "Red"
            $sslStatus = "EXPIRED"
        } elseif ($domainResult.Ssl_DaysUntilExpiry -lt 30) {
            $sslStatusColor = "Yellow"
            $sslStatus = "Expiring Soon"
        }
        
        Write-Host $sslStatus -ForegroundColor $sslStatusColor
        
        # Show certificate details
        if ($domainResult.Ssl_IssueDate) {
            Write-Host "       Issued: " -NoNewline -ForegroundColor DarkGray
            Write-Host $domainResult.Ssl_IssueDate.ToString("MM/dd/yyyy HH:mm:ss") -ForegroundColor White
        }
        
        if ($domainResult.Ssl_ExpirationDate) {
            Write-Host "       Expires: " -NoNewline -ForegroundColor DarkGray
            Write-Host $domainResult.Ssl_ExpirationDate.ToString("MM/dd/yyyy HH:mm:ss") -ForegroundColor White
            
            Write-Host "       Days Until Expiry: " -NoNewline -ForegroundColor DarkGray
            $daysColor = if ($domainResult.Ssl_DaysUntilExpiry -lt 0) { "Red" } elseif ($domainResult.Ssl_DaysUntilExpiry -lt 30) { "Yellow" } else { "Green" }
            Write-Host $domainResult.Ssl_DaysUntilExpiry -ForegroundColor $daysColor
        }
        
        if ($domainResult.Ssl_Issuer) {
            Write-Host "       Issuer: " -NoNewline -ForegroundColor DarkGray
            
            # Clean up issuer string for better display
            $issuerDisplay = $domainResult.Ssl_Issuer
            if ($issuerDisplay -match "CN=([^,]+)") {
                $issuerDisplay = $matches[1]
            }
            
            Write-Host $issuerDisplay -ForegroundColor White
        }
    } else {
        Write-Host "Not Available" -ForegroundColor Red
        
        if ($domainResult.Ssl_Error) {
            Write-Host "       Error: " -NoNewline -ForegroundColor DarkGray
            Write-Host $domainResult.Ssl_Error -ForegroundColor Red
        }
    }
    
    # Display Domain Registration information
    Write-Host "Domain Registration: " -ForegroundColor Green -NoNewline
    
    if ($domainResult.Reg_HasData) {
        # Determine registration status color
        $regStatusColor = "Green"
        $regStatus = "Valid"
        
        if ($domainResult.Reg_DaysUntilExpiry -lt 0) {
            $regStatusColor = "Red"
            $regStatus = "EXPIRED"
        } elseif ($domainResult.Reg_DaysUntilExpiry -lt 30) {
            $regStatusColor = "Red"
            $regStatus = "CRITICAL - Expiring Very Soon"
        } elseif ($domainResult.Reg_DaysUntilExpiry -lt 90) {
            $regStatusColor = "Yellow"
            $regStatus = "Expiring Soon"
        }
        
        Write-Host $regStatus -ForegroundColor $regStatusColor
        
        # Show registration details
        if ($domainResult.Reg_RegistrationDate) {
            Write-Host "       Registered: " -NoNewline -ForegroundColor DarkGray
            Write-Host $domainResult.Reg_RegistrationDate.ToString("MM/dd/yyyy") -ForegroundColor White
        }
        
        if ($domainResult.Reg_ExpirationDate) {
            Write-Host "       Expires: " -NoNewline -ForegroundColor DarkGray
            Write-Host $domainResult.Reg_ExpirationDate.ToString("MM/dd/yyyy") -ForegroundColor White
            
            Write-Host "       Days Until Expiry: " -NoNewline -ForegroundColor DarkGray
            $daysColor = if ($domainResult.Reg_DaysUntilExpiry -lt 0) { "Red" } elseif ($domainResult.Reg_DaysUntilExpiry -lt 30) { "Red" } elseif ($domainResult.Reg_DaysUntilExpiry -lt 90) { "Yellow" } else { "Green" }
            Write-Host $domainResult.Reg_DaysUntilExpiry -ForegroundColor $daysColor
        }
    } else {
        Write-Host "Data Not Available" -ForegroundColor Gray
    }
    
    # Web Hosting Check
    Write-Host "Web Hosting: " -ForegroundColor Green -NoNewline

    $ewsHostingFound = $false
    $hostingMessage = ""

    if ($domainResult.A_Records.Count -gt 0 -and $domainResult.A_Records[0] -ne "None") {
        foreach ($aRecord in $domainResult.A_Records) {
            if ($null -ne $aRecord -and ![string]::IsNullOrWhiteSpace($aRecord)) {
                $ip = $aRecord.Trim()
            }
            # Check for EWS InMotion
            if ($ip -eq "23.235.195.246") {
                $hostingMessage = "Pointed to EWS InMotion"
                $ewsHostingFound = $true
                break
            }
            # Check for EWS Sucuri
            elseif ($ip -in @("192.124.249.5", "192.124.249.55", "192.124.249.155", "192.124.249.105")) {
                $hostingMessage = "Pointed to EWS Sucuri"
                $ewsHostingFound = $true
                break
            }
        }
    }

    if ($ewsHostingFound) {
        Write-Host $hostingMessage -ForegroundColor Cyan
    } else {
        Write-Host "Not Hosted" -ForegroundColor Gray
    }
    
    Write-Host ""
}

# SHORT ALIAS FUNCTION FOR 'sd'
function global:sd {
    param([int]$Number)
    Show-Details $Number
}

# ============================================================
# SHOW ALL DNS RECORDS
# ============================================================
function global:Show-AllDns {
    param([int]$Number)
    
    $domainResult = $global:DomainResults | Where-Object { $_.Index -eq $Number }
    if (-not $domainResult) {
        Write-Host "Domain #$Number not found in results." -ForegroundColor Red
        return
    }
    
    $domain = $domainResult.Domain
    
    Write-Host ""
    Write-Host "=== All DNS Records for $domain ===" -ForegroundColor Yellow
    Write-Host ""
    
    # Record types to query
    $recordTypes = @("A", "AAAA", "CNAME", "MX", "NS", "SOA", "TXT", "CAA", "SRV")
    
    foreach ($type in $recordTypes) {
        $records = $null
        try {
            $records = Resolve-DnsName -Name $domain -Type $type -ErrorAction SilentlyContinue 2>$null
        } catch {
            # Silently continue
        }
        
        # Filter to only the requested record type (Resolve-DnsName can return additional records)
        $filtered = if ($records) {
            $records | Where-Object { $_.QueryType -eq $type -or $_.Type -eq $type }
        } else {
            $null
        }
        
        if (-not $filtered -or @($filtered).Count -eq 0) {
            Write-Host "$type" -ForegroundColor DarkGray -NoNewline
            Write-Host "  (none)" -ForegroundColor DarkGray
            continue
        }
        
        $first = $true
        foreach ($record in @($filtered)) {
            $ttlDisplay = ""
            if ($record.PSObject.Properties['TTL'] -and $null -ne $record.TTL) {
                $ttlDisplay = "  TTL: $(Format-Ttl $record.TTL)"
            }
            
            if ($first) {
                Write-Host "$type" -ForegroundColor Green -NoNewline
                Write-Host "  " -NoNewline
            } else {
                Write-Host (" " * ($type.Length)) -NoNewline
                Write-Host "  " -NoNewline
            }
            
            switch ($type) {
                "A" {
                    Write-Host $record.IPAddress -ForegroundColor Yellow -NoNewline
                    Write-Host $ttlDisplay -ForegroundColor DarkGray
                }
                "AAAA" {
                    Write-Host $record.IPAddress -ForegroundColor Yellow -NoNewline
                    Write-Host $ttlDisplay -ForegroundColor DarkGray
                }
                "CNAME" {
                    Write-Host $record.NameHost -ForegroundColor DarkCyan -NoNewline
                    Write-Host $ttlDisplay -ForegroundColor DarkGray
                }
                "MX" {
                    Write-Host "($($record.Preference)) " -ForegroundColor DarkGray -NoNewline
                    Write-Host $record.NameExchange -ForegroundColor Cyan -NoNewline
                    Write-Host $ttlDisplay -ForegroundColor DarkGray
                }
                "NS" {
                    Write-Host $record.NameHost -ForegroundColor White -NoNewline
                    Write-Host $ttlDisplay -ForegroundColor DarkGray
                }
                "SOA" {
                    Write-Host "Primary: " -ForegroundColor DarkGray -NoNewline
                    Write-Host $record.PrimaryServer -ForegroundColor White
                    Write-Host (" " * ($type.Length + 2)) -NoNewline
                    Write-Host "Admin: " -ForegroundColor DarkGray -NoNewline
                    Write-Host $record.NameAdministrator -ForegroundColor White
                    Write-Host (" " * ($type.Length + 2)) -NoNewline
                    Write-Host "Serial: " -ForegroundColor DarkGray -NoNewline
                    Write-Host $record.SerialNumber -ForegroundColor White -NoNewline
                    Write-Host "  Refresh: " -ForegroundColor DarkGray -NoNewline
                    Write-Host (Format-Ttl $record.TimeToZoneRefresh) -ForegroundColor White -NoNewline
                    Write-Host "  Retry: " -ForegroundColor DarkGray -NoNewline
                    Write-Host (Format-Ttl $record.TimeToZoneFailureRetry) -ForegroundColor White -NoNewline
                    Write-Host "  Expire: " -ForegroundColor DarkGray -NoNewline
                    Write-Host (Format-Ttl $record.TimeToExpiration) -ForegroundColor White
                    Write-Host (" " * ($type.Length + 2)) -NoNewline
                    Write-Host "Default TTL: " -ForegroundColor DarkGray -NoNewline
                    Write-Host (Format-Ttl $record.DefaultTTL) -ForegroundColor White -NoNewline
                    Write-Host $ttlDisplay -ForegroundColor DarkGray
                }
                "TXT" {
                    $txtValue = $record.Strings -join ""
                    # Colorize known record types
                    if ($txtValue -like "v=spf1*") {
                        Write-Host "[SPF] " -ForegroundColor Green -NoNewline
                        Write-Host $txtValue -ForegroundColor DarkGray -NoNewline
                    } elseif ($txtValue -like "v=DMARC1*" -or $txtValue -like "v=dmarc1*") {
                        Write-Host "[DMARC] " -ForegroundColor Green -NoNewline
                        Write-Host $txtValue -ForegroundColor DarkGray -NoNewline
                    } elseif ($txtValue -like "google-site-verification=*") {
                        Write-Host "[Google Verify] " -ForegroundColor Magenta -NoNewline
                        Write-Host $txtValue -ForegroundColor DarkGray -NoNewline
                    } elseif ($txtValue -like "MS=*") {
                        Write-Host "[Microsoft Verify] " -ForegroundColor Magenta -NoNewline
                        Write-Host $txtValue -ForegroundColor DarkGray -NoNewline
                    } elseif ($txtValue -like "facebook-domain-verification=*") {
                        Write-Host "[Facebook Verify] " -ForegroundColor Magenta -NoNewline
                        Write-Host $txtValue -ForegroundColor DarkGray -NoNewline
                    } elseif ($txtValue -like "apple-domain-verification=*") {
                        Write-Host "[Apple Verify] " -ForegroundColor Magenta -NoNewline
                        Write-Host $txtValue -ForegroundColor DarkGray -NoNewline
                    } elseif ($txtValue -like "atlassian-domain-verification=*") {
                        Write-Host "[Atlassian Verify] " -ForegroundColor Magenta -NoNewline
                        Write-Host $txtValue -ForegroundColor DarkGray -NoNewline
                    } elseif ($txtValue -like "docusign=*") {
                        Write-Host "[DocuSign Verify] " -ForegroundColor Magenta -NoNewline
                        Write-Host $txtValue -ForegroundColor DarkGray -NoNewline
                    } elseif ($txtValue -like "_globalsign-domain-verification=*") {
                        Write-Host "[GlobalSign Verify] " -ForegroundColor Magenta -NoNewline
                        Write-Host $txtValue -ForegroundColor DarkGray -NoNewline
                    } else {
                        Write-Host $txtValue -ForegroundColor DarkGray -NoNewline
                    }
                    Write-Host $ttlDisplay -ForegroundColor DarkGray
                }
                "CAA" {
                    Write-Host "$($record.Flag) " -ForegroundColor DarkGray -NoNewline
                    Write-Host "$($record.Tag) " -ForegroundColor White -NoNewline
                    Write-Host "`"$($record.Value)`"" -ForegroundColor Cyan -NoNewline
                    Write-Host $ttlDisplay -ForegroundColor DarkGray
                }
                "SRV" {
                    Write-Host "Priority: $($record.Priority) " -ForegroundColor DarkGray -NoNewline
                    Write-Host "Weight: $($record.Weight) " -ForegroundColor DarkGray -NoNewline
                    Write-Host "Port: $($record.Port) " -ForegroundColor DarkGray -NoNewline
                    Write-Host $record.NameTarget -ForegroundColor Cyan -NoNewline
                    Write-Host $ttlDisplay -ForegroundColor DarkGray
                }
                default {
                    Write-Host ($record | Out-String).Trim() -ForegroundColor DarkGray
                }
            }
            
            $first = $false
        }
    }
    
    # --- DMARC (special subdomain: _dmarc.) ---
    Write-Host ""
    Write-Host "--- Additional Subzone Records ---" -ForegroundColor Cyan
    Write-Host ""
    
    # DMARC
    $dmarcRecords = $null
    try {
        $dmarcRecords = Resolve-DnsName -Name "_dmarc.$domain" -Type TXT -ErrorAction SilentlyContinue 2>$null |
            Where-Object { $_.Type -eq "TXT" -or $_.QueryType -eq "TXT" }
    } catch {}
    
    if ($dmarcRecords -and @($dmarcRecords).Count -gt 0) {
        foreach ($record in @($dmarcRecords)) {
            $txtValue = $record.Strings -join ""
            $ttlDisplay = ""
            if ($record.PSObject.Properties['TTL'] -and $null -ne $record.TTL) {
                $ttlDisplay = "  TTL: $(Format-Ttl $record.TTL)"
            }
            Write-Host "_dmarc" -ForegroundColor Green -NoNewline
            Write-Host "  [DMARC] " -ForegroundColor Green -NoNewline
            Write-Host $txtValue -ForegroundColor DarkGray -NoNewline
            Write-Host $ttlDisplay -ForegroundColor DarkGray
        }
    } else {
        Write-Host "_dmarc" -ForegroundColor DarkGray -NoNewline
        Write-Host "  (none)" -ForegroundColor DarkGray
    }
    
    # DKIM (use the selector we already found, if any)
    if ($domainResult.Has_Dkim -eq "Yes" -and $domainResult.Dkim_Selector) {
        $dkimName = "$($domainResult.Dkim_Selector)._domainkey.$domain"
        $dkimRecords = $null
        try {
            $dkimRecords = Resolve-DnsName -Name $dkimName -Type TXT -ErrorAction SilentlyContinue 2>$null
        } catch {}
        
        if ($dkimRecords) {
            $first = $true
            foreach ($record in @($dkimRecords)) {
                $ttlDisplay = ""
                if ($record.PSObject.Properties['TTL'] -and $null -ne $record.TTL) {
                    $ttlDisplay = "  TTL: $(Format-Ttl $record.TTL)"
                }
                
                $label = "$($domainResult.Dkim_Selector)._domainkey"
                if ($first) {
                    Write-Host $label -ForegroundColor Green -NoNewline
                    Write-Host "  " -NoNewline
                } else {
                    Write-Host (" " * ($label.Length)) -NoNewline
                    Write-Host "  " -NoNewline
                }
                
                if ($record.Type -eq "CNAME" -or $record.QueryType -eq "CNAME") {
                    Write-Host "[DKIM CNAME] " -ForegroundColor Green -NoNewline
                    Write-Host $record.NameHost -ForegroundColor DarkCyan -NoNewline
                } else {
                    $txtValue = $record.Strings -join ""
                    if ($txtValue.Length -gt 100) {
                        $txtValue = $txtValue.Substring(0, 97) + "..."
                    }
                    Write-Host "[DKIM] " -ForegroundColor Green -NoNewline
                    Write-Host $txtValue -ForegroundColor DarkGray -NoNewline
                }
                Write-Host $ttlDisplay -ForegroundColor DarkGray
                $first = $false
            }
        }
    } else {
        Write-Host "_domainkey" -ForegroundColor DarkGray -NoNewline
        Write-Host "  (no DKIM selector found)" -ForegroundColor DarkGray
    }
    
    # CNAME www
    $wwwRecords = $null
    try {
        $wwwRecords = Resolve-DnsName -Name "www.$domain" -Type CNAME -ErrorAction SilentlyContinue 2>$null |
            Where-Object { $_.Type -eq "CNAME" -or $_.QueryType -eq "CNAME" }
    } catch {}
    
    if ($wwwRecords -and @($wwwRecords).Count -gt 0) {
        foreach ($record in @($wwwRecords)) {
            $ttlDisplay = ""
            if ($record.PSObject.Properties['TTL'] -and $null -ne $record.TTL) {
                $ttlDisplay = "  TTL: $(Format-Ttl $record.TTL)"
            }
            Write-Host "www" -ForegroundColor Green -NoNewline
            Write-Host "  CNAME -> " -ForegroundColor DarkGray -NoNewline
            Write-Host $record.NameHost -ForegroundColor DarkCyan -NoNewline
            Write-Host $ttlDisplay -ForegroundColor DarkGray
        }
    } else {
        Write-Host "www" -ForegroundColor DarkGray -NoNewline
        Write-Host "  (no CNAME)" -ForegroundColor DarkGray
    }
    
    # Reverse PTR for each A record IP
    if ($domainResult.A_Records.Count -gt 0 -and $domainResult.A_Records[0] -ne "None") {
        Write-Host ""
        Write-Host "--- Reverse DNS (PTR) ---" -ForegroundColor Cyan
        Write-Host ""
        
        foreach ($ip in $domainResult.A_Records) {
            if ($null -eq $ip -or [string]::IsNullOrWhiteSpace($ip)) { continue }
            
            $ptrRecord = $null
            try {
                $ptrRecord = Resolve-DnsName -Name $ip.Trim() -Type PTR -ErrorAction SilentlyContinue 2>$null |
                    Where-Object { $_.Type -eq "PTR" -or $_.QueryType -eq "PTR" }
            } catch {}
            
            Write-Host "$($ip.Trim())" -ForegroundColor Yellow -NoNewline
            if ($ptrRecord -and @($ptrRecord).Count -gt 0) {
                $ptrNames = (@($ptrRecord) | ForEach-Object { $_.NameHost }) -join ", "
                Write-Host "  -> " -ForegroundColor DarkGray -NoNewline
                Write-Host $ptrNames -ForegroundColor White
            } else {
                Write-Host "  (no PTR)" -ForegroundColor DarkGray
            }
        }
    }
    
    Write-Host ""
}

# SHORT ALIAS FUNCTION FOR 'sda'
function global:sda {
    param([int]$Number)
    Show-AllDns $Number
}
