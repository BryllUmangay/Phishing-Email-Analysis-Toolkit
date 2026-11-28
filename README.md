
# Phishing Email Analysis Toolkit

A Python-based email security analysis tool designed to extract email indicators, identify potentially suspicious patterns, enrich reputation data using VirusTotal, and generate structured investigation reports.

## Project Version

Version 2.0

## Project Objectives

- Automate basic phishing email analysis.
- Extract email header information.
- Identify sender and Reply-To domain mismatches.
- Extract URLs and identify URL anomalies.
- Calculate SHA-256 hashes of attachments.
- Review reported SPF, DKIM and DMARC results.
- Enrich URL and file-hash indicators using VirusTotal.
- Generate JSON and Markdown investigation reports.

## Features

| Feature | Description |
|---|---|
| Email Header Analysis | Extracts sender, recipient, subject, Reply-To and Return-Path |
| Authentication Analysis | Reads reported SPF, DKIM and DMARC results |
| URL Extraction | Extracts URLs and associated domains |
| URL Heuristic Detection | Identifies IP-based URLs, punycode, user-information, unusual ports and other URL characteristics |
| Attachment Analysis | Collects filenames, MIME types, sizes and SHA-256 hashes |
| VirusTotal Integration | Retrieves existing URL and file reputation reports |
| Indicator Detection | Flags configured suspicious patterns |
| Report Generation | Generates JSON and Markdown reports |

## Technologies

- Python 3.11+
- Python Standard Library
- VirusTotal API v3 (optional)
- VS Code
- Git and GitHub

## Project Structure

```text
Phishing-Email-Analysis-Toolkit/
├── README.md
├── .gitignore
├── src/
│   ├── analyzer.py
│   └── virustotal.py
├── samples/
│   ├── suspicious_sample.eml
│   ├── clean_sample.eml
│   ├── vt_lookup_test.eml
│   └── url_heuristics_test.eml
├── docs/
│   ├── methodology.md
│   └── virustotal-integration.md
├── evidence/
│   └── screenshots/
└── reports/
    ├── v2-clean/
    ├── heuristics-output/
    ├── vt-output/
    └── v2-suspicious/
```

## Installation

Clone the repository:

```powershell
git clone https://github.com/BryllUmangay/Phishing-Email-Analysis-Toolkit.git

cd Phishing-Email-Analysis-Toolkit
```

Create a virtual environment:

```powershell
py -m venv .venv

.\.venv\Scripts\Activate.ps1
```

No third-party Python packages are required.

## Usage

### Offline Email Analysis

Analyze a suspicious email:

```powershell
py src\analyzer.py samples\suspicious_sample.eml --output reports\v2-suspicious
```

Analyze a clean email:

```powershell
py src\analyzer.py samples\clean_sample.eml --output reports\v2-clean
```

### URL Heuristic Analysis

```powershell
py src\analyzer.py samples\url_heuristics_test.eml --output reports\heuristics-output
```

### VirusTotal Integration

Configure the API key through an environment variable:

```powershell
$env:VIRUSTOTAL_API_KEY = "YOUR_API_KEY"
```

Run an existing URL and file reputation lookup:

```powershell
py src\analyzer.py samples\vt_lookup_test.eml --output reports\vt-output --virustotal
```

VirusTotal integration is optional. Offline analysis remains available without an API key.

## Testing

The project includes synthetic test scenarios:

1. Suspicious email analysis.
2. Clean email analysis.
3. URL heuristic detection.
4. VirusTotal URL reputation lookup.

## Reports

The toolkit generates:

- `analysis.json`: Structured email analysis and reputation data.
- `report.md`: Human-readable investigation report.

## Security and Privacy

- Attachments are hashed in memory and are not uploaded.
- URLs are queried against existing VirusTotal reports only.
- The tool does not submit URLs for fresh scanning.
- VirusTotal lookups may disclose queried indicators to the external service.
- Only public, non-sensitive laboratory indicators should be queried.
- API keys must never be committed to GitHub.

## Limitations

- Email authentication results are read from headers and are not independently verified.
- URL detection uses heuristics and may generate false positives.
- VirusTotal reports may be unavailable or outdated.
- Reputation scores do not independently establish maliciousness.
- No attachment execution or dynamic malware analysis is performed.
- A zero malicious detection count does not establish that an indicator is safe.

## Project Purpose

An authorized cybersecurity learning project demonstrating email analysis, IOC extraction, Python automation, threat-intelligence enrichment, and security investigation reporting.

This is a laboratory project, not a production-grade email security platform.

## Author

Bryll Wrex Umangay

Cybersecurity Portfolio Project
