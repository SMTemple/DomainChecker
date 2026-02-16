# DomainChecker PowerShell Tool

A comprehensive PowerShell tool for analyzing domain configurations, including DNS records, email security settings, SSL certificates, and domain registration information. Now with a clean modular architecture for better maintainability.

## Features

The DomainChecker tool analyzes multiple aspects of domain configuration:

- **Email Security Records**: SPF, DKIM, and DMARC validation
- **SSL Certificate Analysis**: Certificate validity, expiration dates, and issuer information
- **DNS Records**: A, MX, and NS record information
- **Domain Registration**: Registration dates, expiration dates, and registrar information
- **Intelligent DKIM Detection**: Automatically predicts DKIM selectors based on MX records
- **EWS Hosting Detection**: Identifies domains hosted on specific EWS infrastructure

## Installation

### Prerequisites

- PowerShell 5.1 or later
- The `Whois` PowerShell module (install with: `Install-Module -Name Whois`)

### Setup

1. Clone or download this repository to your local machine
2. Ensure all files maintain their directory structure:

   ```text
   DomainChecker/
   ├── DomainChecker.ps1          # Main entry point script
   ├── MODULAR_README.md          # Detailed modular documentation
   └── Modules/                   # Core modules
       ├── DomainChecker.psm1     # Main orchestrating module
       ├── DnsModule.psm1         # DNS operations and caching
       ├── SslModule.psm1         # SSL certificate validation
       ├── WhoisModule.psm1       # Domain registration parsing
       ├── DkimModule.psm1        # DKIM record discovery
       └── DisplayModule.psm1     # Output formatting and colors
   ```

## Usage

### Basic Usage

Run the tool from PowerShell by navigating to the DomainChecker directory and using:

```powershell
.\DomainChecker.ps1 -Domains "example.com"
```

### Multiple Domains

You can check multiple domains in a single command:

```powershell
.\DomainChecker.ps1 -Domains "example.com","test.com","another.com"
```

### Command Alias

For convenience, you can create an alias. Add this to your PowerShell profile:

```powershell
function wc { param([string[]]$domains) & "C:\Path\To\DomainChecker\DomainChecker.ps1" -Domains $domains }
```

Then use it as:

```powershell
# Single domain
wc example.com

# Multiple domains
wc example.com,test.com
wc site1.com, site2.com, site3.com
```

## Output Information

The tool provides a comprehensive table showing:

| Column | Description |
|--------|-------------|
| **Domain** | The domain being analyzed |
| **Root Domain** | The root domain (shows "(same)" for root domains) |
| **SPF** | Whether SPF record exists (Yes/No) |
| **DKIM** | Whether DKIM record exists (Yes/No) |
| **DMARC** | Whether DMARC record exists (Yes/No) |
| **SSL** | SSL certificate status with expiration warnings |
| **REG** | Domain registration status with expiration warnings |
| **A Records** | IP addresses the domain resolves to |
| **MX Records** | Mail exchange servers (with fallback to root domain) |
| **Nameservers** | Name servers from WHOIS data |
| **Registrar** | Domain registrar information |

### Color-Coded Status

- 🟢 **Green**: Valid/Present
- 🔴 **Red**: Invalid/Missing/Expired
- 🟡 **Yellow**: Warning (expiring soon)
- 🔵 **Cyan**: Information (hosting, MX records)
- 🟣 **Magenta**: Nameservers
- ⚫ **Gray**: Unknown/Unavailable

## Detailed Information

After running the tool, you can get detailed information about any domain by using:

```powershell
Show-Details <number>
# or the short alias:
sd <number>
```

Where `<number>` is the index number shown in the results table.

The detailed view shows:
- **SPF Record**: Full content with EWS IP highlighting
- **DKIM Record**: Selector, key type, key length, and structure validation
- **DMARC Record**: Full policy with source indication (subdomain/root)
- **SSL Certificate**: Issue date, expiration, issuer, and days until expiry
- **Domain Registration**: Registration date, expiration, and days until expiry
- **Web Hosting**: EWS hosting detection with service type

## Features in Detail

### Enhanced DKIM Detection

The tool includes 25+ DKIM selectors and intelligent prediction:

**Standard Selectors**: `default`, `selector1`, `selector2`, `dkim`, `mail`, `email`, `key`

**Service-Specific Selectors**: 
- Google/Gmail: `google`
- Office365: `selector1`, `selector2`
- Zoho: `zoho`
- ProtonMail: `protonmail`
- SendGrid: `sendgrid`
- Mailchimp: `mailchimp`, `mandrill`
- And many more...

**Intelligent Prediction**: Analyzes MX records to predict likely selectors based on email service providers.

### SSL Certificate Analysis

Comprehensive SSL certificate validation:
- Certificate validity and chain verification
- Issue and expiration dates with countdown
- Certificate issuer information
- Color-coded expiration warnings (30-day threshold)
- Detailed error reporting for connection issues

### Domain Registration Tracking

Advanced registration monitoring:
- Multi-format date parsing for various registrars
- Registration and expiration date extraction
- Color-coded expiration warnings:
  - 🔴 **Red**: < 30 days (critical)
  - 🟡 **Yellow**: 30-90 days (warning)
  - 🟢 **Green**: > 90 days (safe)

### EWS Hosting Detection

Identifies domains hosted on EWS infrastructure:
- **EWS InMotion**: IP `23.235.195.246`
- **EWS Sucuri**: IPs `192.124.249.5`, `192.124.249.55`, `192.124.249.155`, `192.124.249.105`
- **SPF Integration**: Highlights EWS IPs in SPF records

### Performance Optimizations

- **DNS Caching**: Prevents redundant DNS lookups
- **Intelligent Fallbacks**: Subdomain → root domain for MX/DMARC records
- **Animated Progress**: Spinning loader with timing controls
- **Batch Processing**: Optimized for multiple domain analysis

## Modular Architecture

The tool is built with a clean modular architecture:

- **Separation of Concerns**: Each module handles a specific responsibility
- **Maintainability**: Easy to update individual components
- **Testability**: Modules can be tested independently
- **Reusability**: Modules can be used in other PowerShell projects

See `MODULAR_README.md` for detailed module documentation.

## Error Handling

Robust error handling includes:
- Network timeouts with configurable limits
- DNS resolution failures with graceful fallbacks
- SSL connection issues with detailed error reporting
- Invalid domain names and malformed responses
- WHOIS lookup failures with error context

## Performance

- Built-in animated spinner shows processing progress
- Cached DNS lookups prevent redundant queries
- Configurable timeouts (10-second SSL default)
- Optimized for bulk domain analysis
- Real-time status updates during processing

## Troubleshooting

### Common Issues

1. **Whois Module Missing**: 
   ```powershell
   Install-Module -Name Whois -Force
   ```

2. **Network Timeouts**: Check internet connection and DNS settings

3. **Permission Issues**: Run PowerShell as Administrator if needed

4. **SSL Connection Failures**: Some domains may have restrictive SSL configurations

### Debug Information

The tool provides detailed error information for troubleshooting:
- DNS lookup failures with specific error messages
- SSL connection errors with timeout details
- WHOIS parsing errors with context

## Contributing

Contributions welcome for:
- Additional DKIM selectors
- New hosting provider detection
- Enhanced error handling
- Performance improvements
- Additional DNS record types

## License

This tool is provided as-is for educational and administrative purposes.

## Version History

- **v2.0**: Modular architecture with enhanced features
- **v1.0**: Original monolithic script
