# ---------------- Progress bar state ----------------
$script:progTotal   = 1
$script:progCurrent = 0
$script:progDomain  = ''
$script:progPhase   = ''
$script:progActive  = $false
$script:progWidth   = 22

# Helper function to format TTL values in human-readable format
function Format-Ttl {
    param([int]$Seconds)
    
    if ($Seconds -ge 86400) {
        $days = [math]::Floor($Seconds / 86400)
        return "$Seconds seconds ($days days)"
    } elseif ($Seconds -ge 3600) {
        $hours = [math]::Floor($Seconds / 3600)
        return "$Seconds seconds ($hours hrs)"
    } elseif ($Seconds -ge 60) {
        $minutes = [math]::Round($Seconds / 60, 1)
        return "$Seconds seconds ($minutes min)"
    } else {
        return "$Seconds seconds"
    }
}

# Begin a progress run. $Total is the total number of steps across all domains.
function Start-Progress {
    param([int]$Total)
    $script:progTotal   = [Math]::Max(1, $Total)
    $script:progCurrent = 0
    $script:progDomain  = ''
    $script:progPhase   = 'starting'
    $script:progActive  = $true
    Set-CursorVisibility $false
    Write-ProgressBar
}

# Advance the progress bar by one (or more) steps and update the current domain/phase labels.
function Step-Progress {
    param([string]$Domain, [string]$Phase, [int]$Advance = 1)
    if (-not $script:progActive) { return }
    if ($Domain) { $script:progDomain = $Domain }
    if ($Phase)  { $script:progPhase  = $Phase }
    $script:progCurrent = [Math]::Min($script:progTotal, $script:progCurrent + $Advance)
    Write-ProgressBar
}

# Render the single-line in-place progress bar:  Checking <domain>  [=====-----] (62%)  <phase>
function Write-ProgressBar {
    if (-not $script:progActive) { return }
    $pct = [int][Math]::Floor(($script:progCurrent / $script:progTotal) * 100)
    if ($pct -gt 100) { $pct = 100 }
    $w = $script:progWidth
    $filled = [int][Math]::Round(($pct / 100.0) * $w)
    if ($filled -gt $w) { $filled = $w }
    if ($filled -lt 0)  { $filled = 0 }
    $eq  = '=' * $filled
    $bar = '-' * ($w - $filled)

    Write-Host "`r " -NoNewline
    Write-Host "Checking " -ForegroundColor DarkGray -NoNewline
    Write-Host $script:progDomain.PadRight(28) -ForegroundColor White -NoNewline
    Write-Host "[" -ForegroundColor DarkGray -NoNewline
    Write-Host $eq -ForegroundColor Green -NoNewline
    Write-Host $bar -ForegroundColor DarkGray -NoNewline
    Write-Host "] " -ForegroundColor DarkGray -NoNewline
    Write-Host ("({0}%)" -f $pct) -ForegroundColor Cyan -NoNewline
    Write-Host ("  " + $script:progPhase.PadRight(10)) -ForegroundColor DarkGray -NoNewline
}

# Finish the progress run and clear the progress line.
function Complete-Progress {
    if (-not $script:progActive) { return }
    $script:progActive = $false
    $width = 80
    try { $width = [Console]::WindowWidth - 1 } catch { $width = 80 }
    Write-Host ("`r" + (' ' * $width) + "`r") -NoNewline
    Set-CursorVisibility $true
}

# Function to hide/show cursor
function Set-CursorVisibility([bool]$visible) {
    $esc = [char]27
    if ($visible) {
        Write-Host -NoNewline "${esc}[?25h"
    } else {
        Write-Host -NoNewline "${esc}[?25l"
    }
}

# Function to write colored text
function Write-ColoredText($text, $color) {
    Write-Host $text -ForegroundColor $color -NoNewline
}

# Function to write table headers
function Write-TableHeaders {
    param(
        [int]$domainWidth,
        [int]$rootDomainWidth,
        [int]$statusWidth,
        [int]$sslStatusWidth,
        [int]$regStatusWidth,
        [int]$aRecordWidth,
        [int]$cnameWwwWidth,
        [int]$mxRecordWidth,
        [int]$nsRecordWidth,
        [int]$registrarWidth,
        [int]$totalWidth
    )
    
    # Output the header
    Write-Host " " -NoNewline
    Write-ColoredText "Domain".PadRight($domainWidth) "DarkGray"
    Write-ColoredText "Root Domain".PadRight($rootDomainWidth) "DarkGray"
    Write-ColoredText "SPF".PadRight($statusWidth) "DarkGray"
    Write-ColoredText "DKIM".PadRight($statusWidth) "DarkGray"
    Write-ColoredText "DMARC".PadRight($statusWidth) "DarkGray"
    Write-ColoredText "SSL".PadRight($sslStatusWidth) "DarkGray"
    Write-ColoredText "REG".PadRight($regStatusWidth) "DarkGray"
    Write-ColoredText "A Records".PadRight($aRecordWidth) "DarkGray"
    Write-ColoredText "CNAME www".PadRight($cnameWwwWidth) "DarkGray"
    Write-ColoredText "MX Records".PadRight($mxRecordWidth) "DarkGray"
    Write-ColoredText "Nameservers".PadRight($nsRecordWidth) "DarkGray"
    Write-Host "Registrar" -ForegroundColor DarkGray

    # Output the separator
    Write-Host (" " + ("$([char]0x2500)" * $totalWidth)) -ForegroundColor DarkGray
}

function Write-DomainResult {
    param(
        [object]$result,
        [int]$domainWidth,
        [int]$rootDomainWidth,
        [int]$statusWidth,
        [int]$sslStatusWidth,
        [int]$regStatusWidth,
        [int]$aRecordWidth,
        [int]$cnameWwwWidth,
        [int]$mxRecordWidth,
        [int]$nsRecordWidth,
        [int]$registrarWidth,
        [int]$totalWidth
    )
    
    if ($null -eq $result) {
        Write-Host "Encountered a null result, skipping..." -ForegroundColor Red
        return
    }

    # Write headers before each domain's results
    Write-TableHeaders -domainWidth $domainWidth -rootDomainWidth $rootDomainWidth -statusWidth $statusWidth -sslStatusWidth $sslStatusWidth -regStatusWidth $regStatusWidth -aRecordWidth $aRecordWidth -cnameWwwWidth $cnameWwwWidth -mxRecordWidth $mxRecordWidth -nsRecordWidth $nsRecordWidth -registrarWidth $registrarWidth -totalWidth $totalWidth

    try {
        # Handle potentially null values with if-else statements
        $domainValue = if ($null -eq $result.Domain) { "N/A" } else { $result.Domain }
        
        # Check if root domain is the same as requested domain
        $rootDomainValue = if ($null -eq $result.RootDomain) { 
            "N/A" 
        } elseif ($result.Domain -eq $result.RootDomain) {
            "(same)"
        } else {
            $result.RootDomain
        }
        
        $spfValue = if ($null -eq $result.Has_Spf) { "N/A" } else { $result.Has_Spf }
        $dkimValue = if ($null -eq $result.Has_Dkim) { "N/A" } else { $result.Has_Dkim }
        $dmarcValue = if ($null -eq $result.Has_Dmarc) { "N/A" } else { $result.Has_Dmarc }
        $sslValue = if ($null -eq $result.Has_Ssl) { "N/A" } else { $result.Has_Ssl }
        
        # Registration status (N/A when data not available from WHOIS)
        $regValue = if ($result.Reg_HasData) { "Yes" } else { "N/A" }
        
        Write-Host " " -NoNewline
        Write-ColoredText $domainValue.PadRight($domainWidth) "White"

        # Use DarkGray for "(same)" root domain
        if ($rootDomainValue -eq "(same)") {
            Write-ColoredText $rootDomainValue.PadRight($rootDomainWidth) "DarkGray"
        } else {
            Write-ColoredText $rootDomainValue.PadRight($rootDomainWidth) "White"
        }
        
        Write-ColoredText $spfValue.PadRight($statusWidth) $(if ($spfValue -eq "Yes") { "Green" } else { "Red" })
        Write-ColoredText $dkimValue.PadRight($statusWidth) $(if ($dkimValue -eq "Yes") { "Green" } else { "Red" })
        Write-ColoredText $dmarcValue.PadRight($statusWidth) $(if ($dmarcValue -eq "Yes") { "Green" } else { "Red" })
        
        # SSL status with expiration warning
        $sslColor = if ($sslValue -eq "Yes") {
            if ($result.Ssl_DaysUntilExpiry -lt 30 -and $result.Ssl_DaysUntilExpiry -ge 0) {
                "Yellow"  # Expiring soon
            } elseif ($result.Ssl_DaysUntilExpiry -lt 0) {
                "Red"     # Expired
            } else {
                "Green"   # Valid
            }
        } else {
            "Red"
        }
        Write-ColoredText $sslValue.PadRight($sslStatusWidth) $sslColor
        
        # Registration status with expiration warning
        $regColor = if ($regValue -eq "Yes") {
            if ($result.Reg_DaysUntilExpiry -lt 30 -and $result.Reg_DaysUntilExpiry -ge 0) {
                "Red"     # Critical - expiring very soon
            } elseif ($result.Reg_DaysUntilExpiry -lt 90 -and $result.Reg_DaysUntilExpiry -ge 30) {
                "Yellow"  # Warning - expiring soon
            } elseif ($result.Reg_DaysUntilExpiry -lt 0) {
                "Red"     # Expired
            } else {
                "Green"   # Valid
            }
        } else {
            "Gray"
        }
        Write-ColoredText $regValue.PadRight($regStatusWidth) $regColor
        
        # Make sure A_Records, MX_Records, and NS_Records are always collections, not null
        $aRecords = @()
        if ($null -ne $result.A_Records) { 
            $aRecords = @($result.A_Records | Where-Object { ![string]::IsNullOrWhiteSpace($_) })
        }
        if ($aRecords.Count -eq 0) { $aRecords = @("None") }
        
        # CNAME www in its own column
        $cnameWww = @()
        if ($null -ne $result.Cname_WwwTarget -and ![string]::IsNullOrWhiteSpace($result.Cname_WwwTarget)) {
            $cnameWww = @($result.Cname_WwwTarget)
        } else {
            $cnameWww = @("")
        }
                
        $mxRecords = @()
        if ($null -ne $result.MX_Records) { 
            $mxRecords = @($result.MX_Records | Where-Object { 
                ![string]::IsNullOrWhiteSpace($_) -and $_ -ne "()"
            })
        }
        
        if ($mxRecords.Count -eq 0) { $mxRecords = @("(none found)") }
        
        $nsRecords = @()
        if ($null -ne $result.NS_Records) { 
            $nsRecords = @($result.NS_Records | Where-Object { ![string]::IsNullOrWhiteSpace($_) })
        }
        if ($nsRecords.Count -eq 0) { $nsRecords = @("None") }
        
        # Determine the maximum number of lines we need to print
        $maxLines = [Math]::Max([Math]::Max([Math]::Max($aRecords.Count, $cnameWww.Count), $mxRecords.Count), $nsRecords.Count)
        
        for ($i = 0; $i -lt $maxLines; $i++) {
            if ($i -eq 0) {
                # On the first line, we print the domain and status info
                $aRecord = if ($i -lt $aRecords.Count) { $aRecords[$i].ToString() } else { "" }
                $cnameRecord = if ($i -lt $cnameWww.Count) { $cnameWww[$i].ToString() } else { "" }
                $mxRecord = if ($i -lt $mxRecords.Count) { $mxRecords[$i].ToString() } else { "" }
                $nsRecord = if ($i -lt $nsRecords.Count) { $nsRecords[$i].ToString() } else { "" }
                
                Write-ColoredText $aRecord.PadRight($aRecordWidth) "Yellow"
                Write-ColoredText $cnameRecord.PadRight($cnameWwwWidth) "DarkCyan"
                Write-ColoredText $mxRecord.PadRight($mxRecordWidth) "Cyan"
                Write-ColoredText $nsRecord.PadRight($nsRecordWidth) "Magenta"
                
                $registrarValue = if ($null -eq $result.Registrar) { "Unknown" } else { $result.Registrar }
                Write-Host $registrarValue -ForegroundColor Cyan
            } else {
                # On subsequent lines, we only print A, CNAME www, MX and Nameservers
                Write-Host (" " * (1 + $domainWidth + $rootDomainWidth + $statusWidth * 3 + $sslStatusWidth + $regStatusWidth)) -NoNewline
                
                # Handle A records
                if ($i -lt $aRecords.Count) {
                    Write-ColoredText $aRecords[$i].ToString().PadRight($aRecordWidth) "Yellow"
                } else {
                    Write-Host (" " * $aRecordWidth) -NoNewline
                }
                
                # Handle CNAME www
                if ($i -lt $cnameWww.Count) {
                    Write-ColoredText $cnameWww[$i].ToString().PadRight($cnameWwwWidth) "DarkCyan"
                } else {
                    Write-Host (" " * $cnameWwwWidth) -NoNewline
                }
                
                # Handle MX records
                if ($i -lt $mxRecords.Count) {
                    Write-ColoredText $mxRecords[$i].ToString().PadRight($mxRecordWidth) "Cyan"
                } else {
                    Write-Host (" " * $mxRecordWidth) -NoNewline
                }
                
                # Handle NS records
                if ($i -lt $nsRecords.Count) {
                    Write-ColoredText $nsRecords[$i].ToString().PadRight($nsRecordWidth) "Magenta"
                }
                
                Write-Host "" # New line
            }
        }
        
        # Add horizontal bar
        Write-Host (" " + ("$([char]0x2500)" * $totalWidth)) -ForegroundColor DarkGray

        # HOSTING DETECTION LOGIC
        $ewsHostingFound = $false
        $hostingSummary = ""
        
        if ($aRecords.Count -gt 0 -and $aRecords[0] -ne "None") {
            foreach ($aRecord in $aRecords) {
                if ($null -ne $aRecord -and ![string]::IsNullOrWhiteSpace($aRecord)) {
                    $ip = $aRecord.Trim()
                }
                
                # Check for EWS InMotion
                if ($ip -eq "23.235.195.246") {
                    $ewsHostingFound = $true
                    $hostingSummary = "EWS"
                    break
                }
                # Check for EWS Sucuri
                elseif ($ip -in @("192.124.249.5", "192.124.249.55", "192.124.249.155", "192.124.249.105")) {
                    $ewsHostingFound = $true
                    $hostingSummary = "SUCURI"
                    break
                }
            }
        }
        
        # ENHANCED COMPACT SUMMARY SECTION WITH SSL AND REGISTRATION
        $summaryParts = @()

        # SPF Summary
        if ($result.Has_Spf -eq "Yes") {
            if ($result.Spf_Content -match "ip4:\s*23\.235\.195\.246") {
                $summaryParts += "SPF EWS"
            } else {
                $summaryParts += "SPF set"
            }
        }

        # DKIM Summary
        if ($result.Has_Dkim -eq "Yes") {
            $keyInfo = if ($result.Dkim_KeyLength -gt 0) { " $($result.Dkim_KeyLength)b" } else { "" }
            $summaryParts += "DKIM $($result.Dkim_Selector)$keyInfo"
        }

        # DMARC Summary
        if ($result.Has_Dmarc -eq "Yes") {
            $policy = if ($result.Dmarc_Content -match "p=([^;]+)") { $matches[1] } else { "?" }
            $source = if ($result.Dmarc_Source -eq "root") { " (root)" } else { "" }
            $summaryParts += "DMARC $policy$source"
        }

        # SSL Summary
        if ($result.Has_Ssl -eq "Yes") {
            if ($result.Ssl_DaysUntilExpiry -lt 0) {
                $sslSummary = "SSL EXPIRED"
            } elseif ($result.Ssl_DaysUntilExpiry -lt 30) {
                $sslSummary = "SSL $($result.Ssl_DaysUntilExpiry)d"
            } else {
                $sslSummary = "SSL ok"
            }
            if ($result.Ssl_ExpirationDate) {
                $sslSummary += " (exp $($result.Ssl_ExpirationDate.ToString('MM/dd/yyyy')))"
            }
            $summaryParts += $sslSummary
        }

        # Registration Summary
        if ($result.Reg_HasData) {
            if ($result.Reg_DaysUntilExpiry -lt 0) {
                $regSummary = "REG EXPIRED"
            } elseif ($result.Reg_DaysUntilExpiry -lt 30) {
                $regSummary = "REG CRITICAL $($result.Reg_DaysUntilExpiry)d"
            } elseif ($result.Reg_DaysUntilExpiry -lt 90) {
                $regSummary = "REG $($result.Reg_DaysUntilExpiry)d"
            } else {
                $regSummary = "REG ok"
            }
            if ($result.Reg_ExpirationDate) {
                $regSummary += " (exp $($result.Reg_ExpirationDate.ToString('MM/dd/yyyy')))"
            }
            $summaryParts += $regSummary
        }

        # Web Hosting Summary
        if ($ewsHostingFound) {
            $summaryParts += "HOST $hostingSummary"
        }

        if ($summaryParts.Count -gt 0) {
            Write-Host " [$($result.Index)]  " -ForegroundColor Yellow -NoNewline
            Write-Host ($summaryParts -join "  $([char]0x2022)  ") -ForegroundColor Cyan
        }

        # Add horizontal bar and spacing
        Write-Host (" " + ("$([char]0x2500)" * $totalWidth)) -ForegroundColor DarkGray
        Write-Host ""  # Blank line between domains
        
    }
    catch {
        Write-Host "Error processing result for domain $($result.Domain): $_" -ForegroundColor Red
        Write-Host "Debug info:" -ForegroundColor Yellow
        Write-Host "  A_Records: $(($result.A_Records | ForEach-Object { "'$_'" }) -join ', ')" -ForegroundColor Yellow
        Write-Host "  MX_Records: $(($result.MX_Records | ForEach-Object { "'$_'" }) -join ', ')" -ForegroundColor Yellow 
        Write-Host "  NS_Records: $(($result.NS_Records | ForEach-Object { "'$_'" }) -join ', ')" -ForegroundColor Yellow
    }
}

# Enhanced function to show detailed info (works after script completes)
function Show-Details {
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
        Write-Host "SPF: " -ForegroundColor Green -NoNewline
        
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
            Write-Host "      " -NoNewline
            Write-Host "Epic Web Host Detected" -ForegroundColor Green
        } else {
            # No company IP found, display normally
            Write-Host $content -ForegroundColor DarkGray
        }
        
        # Indicate if SPF structure validation passed
        if ($domainResult.Spf_StructValid) {
            Write-Host "      " -NoNewline
            Write-Host "Record structure valid" -ForegroundColor Green
        } else {
            Write-Host "      " -NoNewline
            Write-Host "Warning: Record structure may be incomplete or missing terminator" -ForegroundColor Yellow
        }
        
        # Display TTL if available
        if ($null -ne $currentSpfTtl) {
            Write-Host "      TTL: " -NoNewline -ForegroundColor DarkGray
            Write-Host (Format-Ttl $currentSpfTtl) -NoNewline -ForegroundColor White
            if ($null -ne $domainResult.Spf_AuthTtl) {
                Write-Host " [Set: " -NoNewline -ForegroundColor DarkGray
                Write-Host (Format-Ttl $domainResult.Spf_AuthTtl) -NoNewline -ForegroundColor Cyan
                Write-Host "]" -ForegroundColor DarkGray
            } else {
                Write-Host ""
            }
        }
    }

    # Display DKIM record content if exists
    if ($domainResult.Has_Dkim -eq "Yes") {
        # Enhanced DKIM information display
        $keyInfo = ""
        if ($domainResult.Dkim_KeyType -or $domainResult.Dkim_KeyLength -gt 0) {
            $keyInfo = " ["
            if ($domainResult.Dkim_KeyType) {
                $keyInfo += "Type: $($domainResult.Dkim_KeyType)"
            }
            if ($domainResult.Dkim_KeyLength -gt 0) {
                if ($domainResult.Dkim_KeyType) {
                    $keyInfo += ", "
                }
                $keyInfo += "~$($domainResult.Dkim_KeyLength) bits"
            }
            $keyInfo += "]"
        }
        
        Write-Host "DKIM: " -ForegroundColor Green -NoNewline
        
        if ($domainResult.Dkim_Type -eq "CNAME") {
            Write-Host ($domainResult.Dkim_Selector + "._domainkey (CNAME) -> " + $domainResult.Dkim_Content + $keyInfo) -ForegroundColor DarkGray
        } else {
            # Truncate TXT content if it's too long
            $content = $domainResult.Dkim_Content
            if ($content.Length -gt 80) {
                $content = $content.Substring(0, 77) + "..."
            }
            Write-Host ($domainResult.Dkim_Selector + "._domainkey " + $content + $keyInfo) -ForegroundColor DarkGray
        }
        
        # Indicate if DKIM structure validation passed
        if ($domainResult.Dkim_StructValid) {
            Write-Host "      " -NoNewline
            Write-Host "Record structure valid" -ForegroundColor Green
        } else {
            Write-Host "      " -NoNewline
            Write-Host "Warning: Record structure may be incomplete" -ForegroundColor Yellow
        }
        
        # Display TTL if available
        if ($null -ne $currentDkimTtl) {
            Write-Host "      TTL: " -NoNewline -ForegroundColor DarkGray
            Write-Host (Format-Ttl $currentDkimTtl) -NoNewline -ForegroundColor White
            if ($null -ne $domainResult.Dkim_AuthTtl) {
                Write-Host " [Set: " -NoNewline -ForegroundColor DarkGray
                Write-Host (Format-Ttl $domainResult.Dkim_AuthTtl) -NoNewline -ForegroundColor Cyan
                Write-Host "]" -ForegroundColor DarkGray
            } else {
                Write-Host ""
            }
        }
    }
    
    # Display DMARC record content if exists
    if ($domainResult.Has_Dmarc -eq "Yes" -and $domainResult.Dmarc_Content) {
        $dmarcPrefix = "DMARC: "
        if ($domainResult.Dmarc_Source -eq "root" -and $domainResult.Domain -ne $domainResult.RootDomain) {
            $dmarcPrefix += "[from root] "
        }
        Write-Host $dmarcPrefix -ForegroundColor Green -NoNewline
        Write-Host $domainResult.Dmarc_Content -ForegroundColor DarkGray
        
        # Extract and display DMARC policy info
        if ($domainResult.Dmarc_Content -match "p=([^;]+)") {
            $policy = $matches[1]
            Write-Host "       Policy: " -NoNewline -ForegroundColor DarkGray
            
            $policyColor = switch ($policy) {
                "reject" { "Green" }
                "quarantine" { "Yellow" }
                "none" { "Red" }
                default { "White" }
            }
            
            Write-Host $policy -ForegroundColor $policyColor
        }
        
        # Indicate if DMARC structure validation passed
        if ($domainResult.Dmarc_StructValid) {
            Write-Host "       " -NoNewline
            Write-Host "Record structure valid" -ForegroundColor Green
        } else {
            Write-Host "       " -NoNewline
            Write-Host "Warning: Record structure may be incomplete or missing policy" -ForegroundColor Yellow
        }
        
        # Display TTL if available
        if ($null -ne $currentDmarcTtl) {
            Write-Host "       TTL: " -NoNewline -ForegroundColor DarkGray
            Write-Host (Format-Ttl $currentDmarcTtl) -NoNewline -ForegroundColor White
            if ($null -ne $domainResult.Dmarc_AuthTtl) {
                Write-Host " [Set: " -NoNewline -ForegroundColor DarkGray
                Write-Host (Format-Ttl $domainResult.Dmarc_AuthTtl) -NoNewline -ForegroundColor Cyan
                Write-Host "]" -ForegroundColor DarkGray
            } else {
                Write-Host ""
            }
        }
    }
    
    # Display A Records
    Write-Host "A Records: " -ForegroundColor Green -NoNewline
    
    if ($domainResult.A_Records.Count -gt 0 -and $domainResult.A_Records[0] -ne "None") {
        Write-Host ""
        foreach ($aRecord in $domainResult.A_Records) {
            if ($null -ne $aRecord -and ![string]::IsNullOrWhiteSpace($aRecord)) {
                Write-Host "       " -NoNewline
                Write-Host $aRecord -ForegroundColor Yellow
            }
        }
        
        # Display TTL if available
        if ($null -ne $currentATtl) {
            Write-Host "       TTL: " -NoNewline -ForegroundColor DarkGray
            Write-Host (Format-Ttl $currentATtl) -NoNewline -ForegroundColor White
            if ($null -ne $domainResult.A_AuthTtl) {
                Write-Host " [Set: " -NoNewline -ForegroundColor DarkGray
                Write-Host (Format-Ttl $domainResult.A_AuthTtl) -NoNewline -ForegroundColor Cyan
                Write-Host "]" -ForegroundColor DarkGray
            } else {
                Write-Host ""
            }
        }
        
        # Structure validation
        Write-Host "       Valid Structure: " -NoNewline -ForegroundColor DarkGray
        if ($domainResult.A_StructValid) {
            Write-Host "Yes" -ForegroundColor Green
        } else {
            Write-Host "No - Invalid IP format" -ForegroundColor Yellow
        }
    } else {
        Write-Host "None" -ForegroundColor Gray
    }
    
    # Display CNAME www Record
    Write-Host "CNAME www: " -ForegroundColor Green -NoNewline
    
    if ($null -ne $domainResult.Cname_WwwTarget -and ![string]::IsNullOrWhiteSpace($domainResult.Cname_WwwTarget)) {
        Write-Host ""
        Write-Host "       www.$($domainResult.Domain) -> " -NoNewline -ForegroundColor DarkGray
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
        
        # Display TTL if available
        if ($null -ne $currentCnameWwwTtl) {
            Write-Host "       TTL: " -NoNewline -ForegroundColor DarkGray
            Write-Host (Format-Ttl $currentCnameWwwTtl) -NoNewline -ForegroundColor White
            if ($null -ne $domainResult.Cname_WwwAuthTtl) {
                Write-Host " [Set: " -NoNewline -ForegroundColor DarkGray
                Write-Host (Format-Ttl $domainResult.Cname_WwwAuthTtl) -NoNewline -ForegroundColor Cyan
                Write-Host "]" -ForegroundColor DarkGray
            } else {
                Write-Host ""
            }
        }
    } else {
        Write-Host "Not configured" -ForegroundColor Gray
    }
    
    # Display MX Records
    Write-Host "MX Records: " -ForegroundColor Green -NoNewline
    
    if ($domainResult.MX_Records.Count -gt 0 -and $domainResult.MX_Records[0] -ne "(none found)") {
        Write-Host ""
        foreach ($mxRecord in $domainResult.MX_Records) {
            if ($null -ne $mxRecord -and ![string]::IsNullOrWhiteSpace($mxRecord)) {
                Write-Host "       " -NoNewline
                Write-Host $mxRecord -ForegroundColor Cyan
            }
        }
        
        # Display TTL if available
        if ($null -ne $currentMxTtl) {
            Write-Host "       TTL: " -NoNewline -ForegroundColor DarkGray
            Write-Host (Format-Ttl $currentMxTtl) -NoNewline -ForegroundColor White
            if ($null -ne $domainResult.MX_AuthTtl) {
                Write-Host " [Set: " -NoNewline -ForegroundColor DarkGray
                Write-Host (Format-Ttl $domainResult.MX_AuthTtl) -NoNewline -ForegroundColor Cyan
                Write-Host "]" -ForegroundColor DarkGray
            } else {
                Write-Host ""
            }
        }
        
        # Structure validation
        Write-Host "       Valid Structure: " -NoNewline -ForegroundColor DarkGray
        if ($domainResult.MX_StructValid) {
            Write-Host "Yes" -ForegroundColor Green
        } else {
            Write-Host "No - Invalid MX format or missing hostname" -ForegroundColor Yellow
        }
    } else {
        Write-Host "(none found)" -ForegroundColor Gray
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
    
    # ========== IP ADDRESS OWNERSHIP INFORMATION ==========
    if ($domainResult.A_Records.Count -gt 0 -and $domainResult.A_Records[0] -ne "None") {
        Write-Host "`n--- IP Address Information ---" -ForegroundColor Cyan
        
        foreach ($aRecord in $domainResult.A_Records) {
            if ($null -ne $aRecord -and ![string]::IsNullOrWhiteSpace($aRecord)) {
                $ip = $aRecord.Trim()
                
                Write-Host "`nIP Address: " -ForegroundColor Green -NoNewline
                Write-Host $ip -ForegroundColor Yellow
                
                # Query IP ownership information
                Write-Host "       Querying IP ownership..." -ForegroundColor DarkGray
                $ipInfo = Get-IpAddressInfo -IpAddress $ip
                
                if ($ipInfo.Success) {
                    if ($ipInfo.Organization) {
                        Write-Host "       Owner/Organization: " -NoNewline -ForegroundColor DarkGray
                        Write-Host $ipInfo.Organization -ForegroundColor White
                    }
                    
                    if ($ipInfo.NetworkName) {
                        Write-Host "       Network Name: " -NoNewline -ForegroundColor DarkGray
                        Write-Host $ipInfo.NetworkName -ForegroundColor White
                    }
                    
                    if ($ipInfo.IpRange) {
                        Write-Host "       IP Range: " -NoNewline -ForegroundColor DarkGray
                        Write-Host $ipInfo.IpRange -ForegroundColor White
                    }
                    
                    if ($ipInfo.Country) {
                        Write-Host "       Country: " -NoNewline -ForegroundColor DarkGray
                        Write-Host $ipInfo.Country -ForegroundColor White
                    }
                    
                    if ($ipInfo.RegistryName) {
                        Write-Host "       Registry: " -NoNewline -ForegroundColor DarkGray
                        Write-Host $ipInfo.RegistryName -ForegroundColor Cyan
                    }
                } else {
                    Write-Host "       Error: " -NoNewline -ForegroundColor DarkGray
                    Write-Host $ipInfo.Error -ForegroundColor Red
                }
            }
        }
    }
    
    Write-Host ""
}

# SHORT ALIAS FUNCTION FOR 'sd'
function sd {
    param([int]$Number)
    Show-Details $Number
}

Export-ModuleMember -Function Start-Progress, Step-Progress, Complete-Progress, Set-CursorVisibility, Write-ColoredText, Write-TableHeaders, Write-DomainResult, Show-Details, sd 