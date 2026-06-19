# Function to check SSL certificate
function Get-SslCertificateInfo {
    param(
        [string]$Domain,
        [int]$Port = 443,
        [int]$TimeoutMs = 5000
    )
    
    $result = @{
        HasSsl = $false
        IsValid = $false
        IssueDate = $null
        ExpirationDate = $null
        Issuer = $null
        Subject = $null
        DaysUntilExpiry = $null
        Error = $null
    }
    
    try {
        # Create TCP client with timeout
        $tcpClient = New-Object System.Net.Sockets.TcpClient
        $connectTask = $tcpClient.ConnectAsync($Domain, $Port)
        
        # Wait for connection with timeout
        if (-not $connectTask.Wait($TimeoutMs)) {
            $result.Error = "Connection timeout"
            return $result
        }
        
        if (-not $tcpClient.Connected) {
            $result.Error = "Cannot connect to $Domain`:$Port"
            return $result
        }
        
        # Bound a stalled TLS handshake: the SslStream reads/writes through the
        # socket, which honors these timeouts and throws instead of hanging.
        # (Done synchronously on purpose -- the cert-validation callback below is a
        # PowerShell scriptblock and must run on this runspace thread, not a
        # thread-pool continuation, so AuthenticateAsClientAsync is NOT usable here.)
        $tcpClient.ReceiveTimeout = $TimeoutMs
        $tcpClient.SendTimeout = $TimeoutMs

        # Create SSL stream
        $sslStream = New-Object System.Net.Security.SslStream($tcpClient.GetStream(), $false, {$true})
        $sslStream.ReadTimeout = $TimeoutMs
        $sslStream.WriteTimeout = $TimeoutMs

        # Authenticate as client
        $sslStream.AuthenticateAsClient($Domain)

        # Get certificate
        $cert = $sslStream.RemoteCertificate
        
        if ($cert) {
            $x509cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 $cert
            
            $result.HasSsl = $true
            $result.IsValid = $true
            $result.IssueDate = $x509cert.NotBefore
            $result.ExpirationDate = $x509cert.NotAfter
            $result.Issuer = $x509cert.Issuer
            $result.Subject = $x509cert.Subject
            
            # Calculate days until expiry
            $timespan = $x509cert.NotAfter - (Get-Date)
            $result.DaysUntilExpiry = [math]::Floor($timespan.TotalDays)
        }
        
        # Clean up
        $sslStream.Close()
        $tcpClient.Close()
    }
    catch {
        $result.Error = $_.Exception.Message
        # Try to clean up connections if they exist
        try { if ($sslStream) { $sslStream.Close() } } catch { }
        try { if ($tcpClient) { $tcpClient.Close() } } catch { }
    }
    
    return $result
}

Export-ModuleMember -Function Get-SslCertificateInfo 