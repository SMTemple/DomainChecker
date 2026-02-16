# Function to extract domain registration expiration from WHOIS data
function Get-DomainRegistrationInfo {
    param([object]$WhoisData)
    
    $result = @{
        ExpirationDate = $null
        DaysUntilExpiry = $null
        RegistrationDate = $null
        HasRegistrationData = $false
    }
    
    if (-not $WhoisData) {
        return $result
    }
    
    # Common property names for expiration dates across different TLDs and registrars
    $expirationProperties = @(
        'ExpirationDate', 'Expiry', 'RegistryExpiryDate', 'RegistrarRegistrationExpirationDate',
        'DomainExpirationDate', 'Expires', 'ValidUntil', 'PaidTill', 'Expiration'
    )
    
    # Common property names for registration/creation dates
    $creationProperties = @(
        'CreationDate', 'Created', 'RegistrationDate', 'DomainRegistrationDate', 
        'RegisteredOn', 'Registered', 'DomainCreated'
    )
    
    # Try to find expiration date
    foreach ($prop in $expirationProperties) {
        if ($WhoisData.PSObject.Properties.Match($prop).Count -gt 0) {
            $expDate = $WhoisData.$prop
            if ($expDate -and $expDate -ne $null) {
                # Handle both DateTime objects and string dates
                if ($expDate -is [DateTime]) {
                    $result.ExpirationDate = $expDate
                } elseif ($expDate -is [string] -and ![string]::IsNullOrWhiteSpace($expDate)) {
                    try {
                        $result.ExpirationDate = [DateTime]::Parse($expDate)
                    } catch {
                        # Try parsing with specific formats if standard parsing fails
                        $formats = @('yyyy-MM-dd', 'dd-MM-yyyy', 'MM/dd/yyyy', 'yyyy-MM-ddTHH:mm:ssZ', 'yyyy-MM-dd HH:mm:ss')
                        foreach ($format in $formats) {
                            try {
                                $result.ExpirationDate = [DateTime]::ParseExact($expDate, $format, $null)
                                break
                            } catch { }
                        }
                    }
                }
                
                if ($result.ExpirationDate) {
                    $result.HasRegistrationData = $true
                    # Calculate days until expiry
                    $timespan = $result.ExpirationDate - (Get-Date)
                    $result.DaysUntilExpiry = [math]::Floor($timespan.TotalDays)
                    break
                }
            }
        }
    }
    
    # Try to find creation/registration date
    foreach ($prop in $creationProperties) {
        if ($WhoisData.PSObject.Properties.Match($prop).Count -gt 0) {
            $createDate = $WhoisData.$prop
            if ($createDate -and $createDate -ne $null) {
                # Handle both DateTime objects and string dates
                if ($createDate -is [DateTime]) {
                    $result.RegistrationDate = $createDate
                } elseif ($createDate -is [string] -and ![string]::IsNullOrWhiteSpace($createDate)) {
                    try {
                        $result.RegistrationDate = [DateTime]::Parse($createDate)
                    } catch {
                        # Try parsing with specific formats if standard parsing fails
                        $formats = @('yyyy-MM-dd', 'dd-MM-yyyy', 'MM/dd/yyyy', 'yyyy-MM-ddTHH:mm:ssZ', 'yyyy-MM-dd HH:mm:ss')
                        foreach ($format in $formats) {
                            try {
                                $result.RegistrationDate = [DateTime]::ParseExact($createDate, $format, $null)
                                break
                            } catch { }
                        }
                    }
                }
                
                if ($result.RegistrationDate) {
                    break
                }
            }
        }
    }
    
    return $result
}

Export-ModuleMember -Function Get-DomainRegistrationInfo 