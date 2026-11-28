# Phishing Email Analysis Methodology

## 1. Objective

Develop a Python-based tool to analyze suspicious
email files and extract security indicators.

## 2. Scope

The project analyzes:

- Email headers
- Sender and Reply-To domains
- Return-Path
- SPF, DKIM and DMARC results from headers
- URLs
- Attachment metadata
- SHA-256 hashes

## 3. Methodology

### Step 1: Email Acquisition
Load a controlled .eml test file.

### Step 2: Header Analysis
Extract relevant email metadata.

### Step 3: Authentication Analysis
Identify reported SPF, DKIM and DMARC results.

### Step 4: URL Analysis
Extract URLs and identify their associated domains.

### Step 5: Attachment Analysis
Collect attachment filenames, MIME types,
sizes and SHA-256 hashes.

### Step 6: Indicator Detection
Identify suspicious patterns using predefined rules.

### Step 7: Reporting
Generate JSON and Markdown investigation reports.

## 4. Test Cases

### Test Case 1: Suspicious Email
Expected: Identify configured suspicious indicators.

### Test Case 2: Clean Email
Expected: No indicators flagged.

## 5. Limitations

- No independent SPF/DKIM/DMARC verification.
- No live URL reputation checking.
- No malware execution or dynamic analysis.
- No attachment extraction or malware scanning.
- Detection rules can generate false positives.

## 6. Conclusion

The toolkit demonstrates basic email security
analysis and automated indicator extraction.