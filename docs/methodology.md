
# Phishing Email Analysis Methodology

## 1. Objective

Develop a Python-based email analysis toolkit to extract email indicators, identify suspicious patterns, and enrich findings using external threat-intelligence data.

## 2. Scope

The toolkit analyzes:

- Email headers
- Sender and Reply-To domains
- Return-Path
- SPF, DKIM and DMARC results from email headers
- URLs and URL characteristics
- Attachment metadata
- SHA-256 hashes
- VirusTotal URL reputation
- VirusTotal file-hash reputation

## 3. Analysis Methodology

### Step 1: Email Acquisition

Load a controlled EML test file.

### Step 2: Header Analysis

Extract sender, recipient, subject, Reply-To, Return-Path and other relevant metadata.

### Step 3: Authentication Analysis

Identify reported SPF, DKIM and DMARC results from Authentication-Results headers.

### Step 4: URL Analysis

Extract URLs from plain-text and HTML email content.

Defang extracted URLs for safer reporting.

### Step 5: URL Heuristic Detection

Inspect URL characteristics, including:

- IP-based hosts
- Punycode hostnames
- URL user-information
- Non-standard ports
- High hostname label counts
- Unusually long URLs

### Step 6: Attachment Analysis

Collect attachment filenames, MIME types, sizes and SHA-256 hashes.

Do not execute attachments.

### Step 7: Threat Intelligence Enrichment

Optionally query VirusTotal API v3 for existing URL and file-hash reputation reports.

Record:

- Lookup status
- Malicious detections
- Suspicious detections
- Harmless results
- Undetected results
- Community reputation
- Last analysis timestamp
- VirusTotal report reference

### Step 8: Indicator Detection

Combine local heuristic findings and available external reputation results.

### Step 9: Report Generation

Generate JSON and Markdown investigation reports.

## 4. Test Cases

### Test Case 1: Suspicious Email

Expected: Identify configured header, authentication and attachment indicators.

### Test Case 2: Clean Email

Expected: No configured indicators flagged.

### Test Case 3: URL Heuristic Analysis

Expected: Detect configured URL characteristics using synthetic test URLs.

### Test Case 4: VirusTotal URL Lookup

Expected: Retrieve an existing URL report or record that no report is available.

## 5. Limitations

- Authentication results are not independently verified.
- Heuristic detections may generate false positives.
- VirusTotal results may be unavailable or outdated.
- Reputation scores are separate from antivirus detection statistics.
- URLs are not submitted for fresh scanning.
- Attachment contents are not uploaded or executed.
- External lookups may disclose queried indicators to VirusTotal.

## 6. Conclusion

The toolkit demonstrates basic phishing email investigation, IOC extraction, heuristic detection, API integration and automated security reporting.
