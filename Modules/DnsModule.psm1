# DNS Cache to improve performance and reduce redundant lookups
$script:dnsCache = @{}

# Function for DNS caching
function Get-CachedDnsRecord {
    param(
        [string]$Domain,
        [string]$RecordType
    )
    
    $cacheKey = "$Domain-$RecordType"
    if ($script:dnsCache.ContainsKey($cacheKey)) {
        return $script:dnsCache[$cacheKey]
    }
    
    $result = Resolve-DnsName $Domain $RecordType -ErrorAction SilentlyContinue
    $script:dnsCache[$cacheKey] = $result
    return $result
}

# Function to extract root domain from a subdomain
function Get-RootDomain {
    param([string]$Domain)
    
    $parts = $Domain.Split('.')
    
    # If domain has 2 or fewer parts, it's already a root domain
    if ($parts.Count -le 2) {
        return $Domain
    }
    
    # Special handling for common TLDs that have 3+ parts
    $tldList = @('co.uk', 'com.au', 'org.uk', 'net.uk', 'ac.uk', 'gov.uk', 'org.au', 'net.au', 'edu.au', 'gov.au')
    
    foreach ($tld in $tldList) {
        if ($Domain.EndsWith(".$tld")) {
            $rootParts = $Domain.Split('.')
            $tldParts = $tld.Split('.')
            
            # Calculate how many parts to take
            $takeCount = $tldParts.Count + 1 # +1 for the domain name itself
            $rootDomain = $rootParts[($rootParts.Count - $takeCount)..($rootParts.Count - 1)] -join '.'
            return $rootDomain
        }
    }
    
    # Default case - take last two parts
    return ($parts[-2..-1] -join '.')
}

Export-ModuleMember -Function Get-CachedDnsRecord, Get-RootDomain 