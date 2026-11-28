
# Phishing Email Analysis Toolkit

A Python-based email security analysis tool designed to extract email indicators, examine authentication results, identify potentially suspicious patterns, and generate structured investigation reports.

## Project Objectives

- Automate basic phishing email analysis.
- Extract important email header information.
- Identify sender and Reply-To domain mismatches.
- Extract URLs and associated domains.
- Calculate SHA-256 hashes of email attachments.
- Review reported SPF, DKIM and DMARC results.
- Generate JSON and Markdown investigation reports.

## Features

| Feature | Description |
|---|---|
| Header Analysis | Extracts sender, recipient, subject, Reply-To and Return-Path |
| Authentication Analysis | Reads reported SPF, DKIM and DMARC results |
| URL Extraction | Extracts URLs and identifies domains |
| Attachment Analysis | Collects filenames, MIME types, sizes and SHA-256 hashes |
| Indicator Detection | Flags predefined suspicious patterns |
| Report Generation | Generates JSON and Markdown reports |

## Technologies

- Python 3.11+
- Python Standard Library
- VS Code
- Git and GitHub

## Project Structure

```text
Phishing-Email-Analysis-Toolkit/
├── README.md
├── src/
│   └── analyzer.py
├── samples/
│   ├── suspicious_sample.eml
│   └── clean_sample.eml
├── docs/
│   └── methodology.md
├── evidence/
│   └── screenshots/
└── reports/
```

## Installation

Clone the repository:

```bash
git clone https://github.com/YOUR_USERNAME/Phishing-Email-Analysis-Toolkit.git
cd Phishing-Email-Analysis-Toolkit
```

Create a virtual environment:

```bash
python -m venv .venv
```

Activate it according to your operating system.

No third-party Python packages are required.

## Usage

Analyze a suspicious email:

```bash
python src/analyzer.py samples/suspicious_sample.eml --output reports/suspicious
```

Analyze a clean email:

```bash
python src/analyzer.py samples/clean_sample.eml --output reports/clean
```

## Testing

Two synthetic email samples are included:

1. Suspicious email: contains deliberately configured indicators such as domain mismatches, authentication failures and an attachment extension requiring review.
2. Clean email: contains no indicators flagged by the current rules.

## Limitations

- Authentication results are read from headers and are not independently verified.
- No live URL reputation checks are performed.
- Attachments are hashed in memory and are not executed.
- Detection logic is heuristic and may produce false positives or false negatives.
- A flagged indicator does not independently establish that an email is malicious.

## Project Purpose

This is an authorized cybersecurity learning project designed to demonstrate basic email analysis, Python automation, IOC extraction and security investigation documentation. It is not a production-grade phishing detection platform.

## Author

Bryll Wrex Umangay

Cybersecurity Portfolio Project
:::
