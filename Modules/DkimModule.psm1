# Enhanced DKIM selectors list
$script:DKIMSelectors = @(
    # Current selectors
    'default', 'selector1', 'selector2', 'google', 'everlytickey1', 'everlytickey2', 'eversrv', 
    'k1', 'k2', 'mxvault', 'dkim',
    
    # Additional common selectors
    'mail', 'email', 'key', 'domainkey', 'emailkey', 'smtp', 
    
    # Service-specific selectors
    'zoho', 'protonmail', 'mailchimp', 'sendgrid', 'amazonses', 'mandrill', 'postmark', 'mailgun',
    'salesforce', 'sparkpost', 'sendinblue', 'hubspot', 'gmail', 'yandex', 'yahoo', 'office365',
    
    # Date-based selectors (used by some providers)
    '20230101', '20220101', '20210101',

    # Additional numbered selectors
    's1', 's2', 'dkim1', 'dkim2', 's2048',

    # --- Provider-documented selectors (added 2026-06-19, verified against provider/ESP docs) ---
    'hs1', 'hs2',                                  # HubSpot
    'km1', 'km2', 'km3', 'km4',                    # Klaviyo (marketing domains)
    'kl1', 'kl2',                                  # Klaviyo (legacy)
    'kt1', 'kt2',                                  # Klaviyo (transactional)
    'ks1', 'ks2',                                  # Klaviyo (service domain)
    'k3',                                          # Mailchimp (3rd selector; k1/k2 already listed)
    'fm1', 'fm2', 'fm3',                           # Fastmail
    'zendesk1', 'zendesk2',                        # Zendesk
    'brevo1', 'brevo2',                            # Brevo (ex-Sendinblue)
    'mailjet',                                     # Mailjet
    'cm',                                          # Campaign Monitor
    'acdkim1',                                     # ActiveCampaign
    'freshdesk',                                   # Freshdesk / Freshworks
    'cka',                                         # ConvertKit / Kit
    'drp',                                         # Drip (when s1/s2 conflict)
    'smtpapi',                                     # SendGrid (legacy)
    'google2',                                     # Google Workspace (key-rotation secondary)

    # --- Relay/tracking signers (added 2026-08-26) ---
    'mailtrack'                                    # Mailtrack / Mailsuite (signs via smtp.gmail.com)
)

# Intelligent selector prediction based on MX records
function Get-PredictedSelectors {
    param([array]$MxRecords)
    
    $predictedSelectors = @()
    
    foreach ($mx in $MxRecords) {
        $mxString = $mx.ToString()
        
        if ($mxString -match "google|gmail|googlemail") {
            $predictedSelectors += 'google'
        }
        elseif ($mxString -match "outlook|hotmail|microsoft|office365") {
            $predictedSelectors += @('selector1', 'selector2')
        }
        elseif ($mxString -match "protonmail") {
            $predictedSelectors += 'protonmail'
        }
        elseif ($mxString -match "zoho") {
            $predictedSelectors += 'zoho'
        }
        elseif ($mxString -match "amazonses|aws") {
            $predictedSelectors += 'amazonses'
        }
        elseif ($mxString -match "mailchimp|mandrill") {
            $predictedSelectors += @('mandrill', 'mailchimp')
        }
        elseif ($mxString -match "sendgrid") {
            $predictedSelectors += 'sendgrid'
        }
        elseif ($mxString -match "yandex") {
            $predictedSelectors += 'yandex'
        }
        elseif ($mxString -match "yahoo") {
            $predictedSelectors += 'yahoo'
        }
    }
    
    return $predictedSelectors | Select-Object -Unique
}

# Automatic DKIM selector discovery (limited brute force)
function Find-DkimSelectors {
    param(
        [string]$Domain,
        [array]$CommonWords = @('mail', 'email', 'dkim', 'key', 'selector', 'domainkey'),
        [scriptblock]$GetDnsRecord
    )
    
    $found = @()
    
    foreach ($word in $CommonWords) {
        $dkimDomain = "$word._domainkey.$Domain"
        $result = & $GetDnsRecord -Domain $dkimDomain -RecordType "TXT"
        
        # Check for DKIM records - v=DKIM1 is optional per RFC 6376
        # Valid DKIM records must have a p= tag (public key)
        if ($result -and (($result.Strings -like "v=DKIM1*") -or ($result.Strings -match "p="))) {
            $found += $word
        }
    }
    
    return $found
}

# Enhanced function to check if a DKIM record is valid and return its content
function Test-DkimRecord {
    param(
        [string]$Domain,
        [string]$Selector,
        [scriptblock]$GetDnsRecord
    )
    
    $dkimDomain = "$Selector._domainkey.$Domain"
    $result = @{
        Valid = $false
        Type = $null
        Content = $null
        Selector = $Selector
        KeyType = $null
        KeyLength = 0
        StructureValid = $false
        Ttl = $null
    }
    
    # First try direct TXT record match
    $txtRecords = & $GetDnsRecord -Domain $dkimDomain -RecordType "TXT"
    
    foreach ($txt in $txtRecords) {
        $txtContent = $txt.Strings -join " "
        
        # Check for DKIM records - v=DKIM1 is optional per RFC 6376
        # A valid DKIM record must have a p= tag (public key)
        # It may optionally start with v=DKIM1 or have k= (key type) tag
        $hasPublicKey = $txtContent -match "p="
        $hasVersionTag = $txtContent -match "v=DKIM1"
        $hasKeyTypeTag = $txtContent -match "k="
        
        # Valid DKIM if it has p= tag AND (has v=DKIM1 OR has k= tag OR starts with a valid DKIM tag)
        $isDkimRecord = $hasPublicKey -and ($hasVersionTag -or $hasKeyTypeTag -or ($txtContent -match "^(v=DKIM1|k=|p=|t=|s=|h=)"))
        
        if ($isDkimRecord) {
            $result.Valid = $true
            $result.Type = "TXT"
            $result.Content = $txtContent
            
            # Capture TTL if available
            if ($txt.PSObject.Properties['TTL']) {
                $result.Ttl = $txt.TTL
            }
            
            # Structure is valid if it has a public key (v=DKIM1 is optional per RFC)
            $result.StructureValid = $hasPublicKey
            
            # Extract key type (defaults to RSA if not specified)
            if ($result.Content -match "k=([a-zA-Z0-9]+)") {
                $result.KeyType = $matches[1]
            } else {
                $result.KeyType = "rsa" # Default
            }
            
            # Estimate key length from base64 length
            if ($result.Content -match "p=([A-Za-z0-9+/=]+)") {
                $keyBase64 = $matches[1]
                $result.KeyLength = [math]::Round(($keyBase64.Length * 6) / 8 * 8)
            }
            
            return $result
        }
    }
    
    # If no direct TXT, try CNAME and follow it to the TXT record
    $cnameRecords = & $GetDnsRecord -Domain $dkimDomain -RecordType "CNAME"
    
    if ($cnameRecords) {
        foreach ($cname in $cnameRecords) {
            # Make sure NameHost property exists and is not null or empty
            if ($cname -and $cname.PSObject.Properties.Match("NameHost").Count -gt 0 -and 
                ![string]::IsNullOrWhiteSpace($cname.NameHost)) {
                
                $result.Type = "CNAME"
                $result.Content = $cname.NameHost
                
                # Try to get TXT record from the CNAME target
                $targetTxt = & $GetDnsRecord -Domain $cname.NameHost -RecordType "TXT"
                
                foreach ($txt in $targetTxt) {
                    $txtContent = $txt.Strings -join " "
                    
                    # Check for DKIM records - v=DKIM1 is optional per RFC 6376
                    $hasPublicKey = $txtContent -match "p="
                    $hasVersionTag = $txtContent -match "v=DKIM1"
                    $hasKeyTypeTag = $txtContent -match "k="
                    
                    $isDkimRecord = $hasPublicKey -and ($hasVersionTag -or $hasKeyTypeTag -or ($txtContent -match "^(v=DKIM1|k=|p=|t=|s=|h=)"))
                    
                    if ($isDkimRecord) {
                        $result.Valid = $true
                        
                        # Structure is valid if it has a public key (v=DKIM1 is optional per RFC)
                        $result.StructureValid = $hasPublicKey
                        
                        return $result
                    }
                }
            }
        }
    }
    
    return $result
}

function Get-DkimSelectors {
    return $script:DKIMSelectors
}

Export-ModuleMember -Function Get-PredictedSelectors, Find-DkimSelectors, Test-DkimRecord, Get-DkimSelectors 