
import argparse
import hashlib
import ipaddress
import json
import os
import re

from datetime import datetime, timezone
from email import policy
from email.parser import BytesParser
from email.utils import getaddresses
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit

from virustotal import VirusTotalClient


# ============================================================
# CONFIGURATION
# ============================================================

URL_PATTERN = re.compile(
    r"""(?i)\b(?:https?://|www\.)[^\s<>"']+"""
)

AUTH_PATTERN = re.compile(
    r"\b(spf|dkim|dmarc)\s*=\s*"
    r"(pass|fail|softfail|neutral|none|"
    r"temperror|permerror)\b",
    re.IGNORECASE
)

RISKY_EXTENSIONS = {
    ".exe",
    ".scr",
    ".js",
    ".vbs",
    ".bat",
    ".cmd",
    ".ps1",
    ".hta",
    ".msi",
    ".jar",
    ".lnk",
    ".docm",
    ".xlsm",
    ".pptm",
    ".iso",
    ".img",
}


# ============================================================
# EMAIL HEADER ANALYSIS
# ============================================================

def get_domain(address):

    if "@" not in address:
        return None

    domain = address.rsplit("@", 1)[1].strip().rstrip(".")

    try:
        return domain.encode("idna").decode("ascii").lower()

    except UnicodeError:
        return domain.lower()


def extract_addresses(message, header_name):

    raw_values = message.get_all(header_name, [])

    parsed = getaddresses(
        [str(value) for value in raw_values]
    )

    results = []

    for display_name, address in parsed:

        if not address:
            continue

        results.append({
            "display_name": display_name,
            "address": address,
            "domain": get_domain(address)
        })

    return results


def first_header(message, name):

    value = message.get(name)

    return str(value).strip() if value else ""


def extract_headers(message):

    return {
        "from": extract_addresses(message, "From"),
        "to": extract_addresses(message, "To"),
        "reply_to": extract_addresses(message, "Reply-To"),
        "return_path": extract_addresses(message, "Return-Path"),

        "subject": first_header(message, "Subject"),
        "date": first_header(message, "Date"),
        "message_id": first_header(message, "Message-ID"),

        "received": [
            str(value)
            for value in message.get_all("Received", [])
        ]
    }


# ============================================================
# EMAIL BODY AND HTML LINK EXTRACTION
# ============================================================

class LinkExtractor(HTMLParser):

    def __init__(self):

        super().__init__()
        self.links = []

    def handle_starttag(self, tag, attrs):

        if tag.lower() not in ("a", "area"):
            return

        for key, value in attrs:

            if key.lower() == "href" and value:
                self.links.append(value)


def extract_body_and_links(message):

    body_parts = []
    html_links = []

    for part in message.walk():

        if part.is_multipart():
            continue

        if part.get_content_disposition() == "attachment":
            continue

        content_type = part.get_content_type()

        if content_type not in ("text/plain", "text/html"):
            continue

        try:

            content = part.get_content()

        except Exception:

            payload = part.get_payload(decode=True) or b""

            charset = part.get_content_charset() or "utf-8"

            content = payload.decode(
                charset,
                errors="replace"
            )

        if not isinstance(content, str):
            continue

        body_parts.append(content)

        if content_type == "text/html":

            parser = LinkExtractor()

            parser.feed(content)

            html_links.extend(parser.links)

    return "\n".join(body_parts), html_links


# ============================================================
# URL ANALYSIS
# ============================================================

def defang_url(url):

    candidate = url

    if candidate.lower().startswith("www."):
        candidate = "https://" + candidate

    try:

        parsed = urlsplit(candidate)

        host = parsed.hostname

        if not host:
            return url

        try:
            host = host.encode("idna").decode("ascii")

        except UnicodeError:
            pass

        safe_host = host.replace(".", "[.]")

        try:
            port = parsed.port

        except ValueError:
            port = None

        if ":" in safe_host:
            safe_host = f"[{safe_host}]"

        netloc = safe_host

        if port:
            netloc += f":{port}"

        scheme = {
            "http": "hxxp",
            "https": "hxxps"
        }.get(parsed.scheme.lower(), parsed.scheme)

        # User-information is deliberately omitted from the
        # displayed URL to avoid exposing embedded credentials.

        return (
            f"{scheme}://{netloc}"
            f"{parsed.path}"
            f"{'?' + parsed.query if parsed.query else ''}"
            f"{'#' + parsed.fragment if parsed.fragment else ''}"
        )

    except (ValueError, UnicodeError):
        return "[invalid or unparseable URL]"


def extract_urls(body, html_links):

    candidates = [
        ("html_href", link)
        for link in html_links
    ]

    candidates.extend(
        ("body_text", link)
        for link in URL_PATTERN.findall(body)
    )

    results = {}

    for source, raw_url in candidates:

        url = raw_url.strip().rstrip(".,;:!?)]}")

        if not url:
            continue

        candidate = url

        if candidate.lower().startswith("www."):
            candidate = "https://" + candidate

        try:

            parsed = urlsplit(candidate)

            if parsed.scheme.lower() not in ("http", "https"):
                continue

            domain = parsed.hostname

            if not domain:
                continue

            # Reject malformed ports.
            port = parsed.port

        except ValueError:
            continue

        normalized_domain = domain.lower()

        try:

            normalized_domain = (
                normalized_domain
                .encode("idna")
                .decode("ascii")
            )

        except UnicodeError:
            continue

        is_ip = False

        try:

            ipaddress.ip_address(normalized_domain)

            is_ip = True

        except ValueError:
            pass

        key = candidate.lower()

        if key in results:
            continue

        results[key] = {
            "url": defang_url(candidate),
            "domain": normalized_domain,
            "source": source,

            # URL heuristic metadata
            "is_ip_address": is_ip,

            "is_punycode": any(
                label.startswith("xn--")
                for label in normalized_domain.split(".")
            ),

            "has_userinfo": (
                parsed.username is not None
                or parsed.password is not None
            ),

            "port": port,

            "hostname_label_count": len(
                normalized_domain.rstrip(".").split(".")
            ),

            "url_length": len(candidate),

            # Used only for API lookups.
            # This field is removed before report generation.
            "_lookup_value": candidate
        }

    return list(results.values())


def detect_url_indicators(urls):

    findings = []

    for item in urls:

        target = item["url"]

        if item["is_ip_address"]:

            findings.append({
                "severity": "Medium",
                "indicator": "IP-based URL",
                "details": (
                    f"URL uses an IP address: {target}"
                )
            })

        if item["is_punycode"]:

            findings.append({
                "severity": "Medium",
                "indicator": "Punycode hostname",
                "details": (
                    f"Hostname contains an xn-- label: {target}"
                )
            })

        if item["has_userinfo"]:

            findings.append({
                "severity": "High",
                "indicator": "URL user-information detected",
                "details": (
                    "URL contains user-information before "
                    f"its hostname: {target}"
                )
            })

        if item["port"] is not None and item["port"] not in (80, 443):

            findings.append({
                "severity": "Low",
                "indicator": "Non-standard URL port",
                "details": (
                    f"URL uses port {item['port']}: {target}"
                )
            })

        if item["hostname_label_count"] >= 5:

            findings.append({
                "severity": "Low",
                "indicator": "High hostname label count",
                "details": (
                    "Hostname has "
                    f"{item['hostname_label_count']} labels: {target}"
                )
            })

        if item["url_length"] > 150:

            findings.append({
                "severity": "Low",
                "indicator": "Unusually long URL",
                "details": (
                    f"URL exceeds 150 characters: {target}"
                )
            })

    return findings


# ============================================================
# ATTACHMENT ANALYSIS
# ============================================================

def extract_attachments(message):

    attachments = []

    for part in message.walk():

        if part.is_multipart():
            continue

        filename = part.get_filename()

        disposition = part.get_content_disposition()

        if not filename and disposition != "attachment":
            continue

        filename = filename or "unnamed_attachment"

        content = part.get_payload(decode=True) or b""

        file_hash = hashlib.sha256(content).hexdigest()

        extension = Path(filename).suffix.lower()

        attachments.append({

            "filename": filename,

            "content_type": part.get_content_type(),

            "size_bytes": len(content),

            "sha256": file_hash,

            "risky_extension": extension in RISKY_EXTENSIONS

        })

    return attachments


# ============================================================
# EMAIL AUTHENTICATION ANALYSIS
# ============================================================

def analyze_authentication(message):

    headers = message.get_all(
        "Authentication-Results", []
    )

    authentication_results = []

    for header in headers:

        matches = AUTH_PATTERN.findall(str(header))

        for method, result in matches:

            authentication_results.append({

                "method": method.lower(),

                "result": result.lower()

            })

    return authentication_results


# ============================================================
# LOCAL SECURITY INDICATOR DETECTION
# ============================================================

def detect_indicators(headers, authentication, attachments):

    findings = []

    def add_finding(severity, indicator, details):

        findings.append({

            "severity": severity,
            "indicator": indicator,
            "details": details

        })

    def domain_set(items):

        return {

            item["domain"]
            for item in items
            if item.get("domain")

        }

    from_domains = domain_set(headers["from"])

    reply_domains = domain_set(headers["reply_to"])

    return_domains = domain_set(headers["return_path"])

    # Reply-To mismatch

    if (
        from_domains
        and reply_domains
        and from_domains.isdisjoint(reply_domains)
    ):

        add_finding(
            "Medium",
            "Reply-To domain mismatch",
            "The Reply-To domain differs from the sender domain."
        )

    # Return-Path mismatch

    if (
        from_domains
        and return_domains
        and from_domains.isdisjoint(return_domains)
    ):

        add_finding(
            "Low",
            "Return-Path domain mismatch",
            "The Return-Path domain differs from the sender domain."
        )

    # Authentication results

    for result in authentication:

        if result["result"] in (
            "fail",
            "softfail",
            "permerror"
        ):

            severity = (
                "High"
                if result["method"] == "dmarc"
                else "Medium"
            )

            add_finding(
                severity,
                f"{result['method'].upper()} {result['result']}",
                f"Reported {result['method'].upper()} "
                f"result: {result['result']}."
            )

    # Attachment extension indicators

    for attachment in attachments:

        if attachment["risky_extension"]:

            add_finding(
                "Medium",
                "Attachment extension requires review",
                f"{attachment['filename']} uses an extension "
                "commonly associated with executable or "
                "macro-enabled content."
            )

    return findings


# ============================================================
# VIRUSTOTAL FINDINGS
# ============================================================

def detect_virustotal_indicators(urls, attachments):

    findings = []

    def check_result(indicator_type, name, result):

        if not result or result.get("status") != "found":
            return

        stats = result.get("last_analysis_stats", {})

        malicious = stats.get("malicious", 0) or 0

        suspicious = stats.get("suspicious", 0) or 0

        if malicious > 0:

            findings.append({

                "severity": "High",

                "indicator": (
                    f"VirusTotal {indicator_type} malicious detections"
                ),

                "details": (
                    f"{name}: {malicious} security engines "
                    "reported malicious."
                )

            })

        elif suspicious > 0:

            findings.append({

                "severity": "Medium",

                "indicator": (
                    f"VirusTotal {indicator_type} suspicious detections"
                ),

                "details": (
                    f"{name}: {suspicious} security engines "
                    "reported suspicious."
                )

            })

    for item in urls:

        check_result(
            "URL",
            item["url"],
            item.get("virustotal")
        )

    for item in attachments:

        check_result(
            "file",
            item["filename"],
            item.get("virustotal")
        )

    return findings


# ============================================================
# COMPLETE EMAIL ANALYSIS
# ============================================================

def parse_email(email_path, vt_client=None):

    with open(email_path, "rb") as file:

        raw_email = file.read()

    message = BytesParser(
        policy=policy.default
    ).parsebytes(raw_email)

    headers = extract_headers(message)

    body, html_links = extract_body_and_links(message)

    urls = extract_urls(body, html_links)

    attachments = extract_attachments(message)

    authentication = analyze_authentication(message)

    # Optional VirusTotal URL lookups

    if vt_client:

        for url in urls:

            lookup_value = url.pop("_lookup_value")

            url["virustotal"] = vt_client.lookup_url(
                lookup_value
            )

    else:

        for url in urls:
            url.pop("_lookup_value", None)

    # Optional VirusTotal file-hash lookups

    if vt_client:

        for attachment in attachments:

            attachment["virustotal"] = (
                vt_client.lookup_file(
                    attachment["sha256"]
                )
            )

    # Local findings

    findings = detect_indicators(
        headers,
        authentication,
        attachments
    )

    findings.extend(
        detect_url_indicators(urls)
    )

    # External reputation findings

    findings.extend(
        detect_virustotal_indicators(
            urls,
            attachments
        )
    )

    return {

        "project": "Phishing Email Analysis Toolkit",

        "version": "2.0",

        "source_file": email_path.name,

        "analyzed_at_utc": datetime.now(
            timezone.utc
        ).isoformat(),

        "virustotal_enabled": vt_client is not None,

        "headers": headers,

        "authentication_results": authentication,

        "urls": urls,

        "attachments": attachments,

        "findings": findings,

        "limitations": [

            "Authentication results are read from email headers "
            "and are not independently verified.",

            "Detection rules use heuristics and can produce "
            "false positives or false negatives.",

            "VirusTotal results are external reputation data "
            "and do not independently establish maliciousness.",

            "VirusTotal lookups may disclose queried indicators "
            "to its dataset.",

            "The tool does not submit URLs for fresh scanning.",

            "The tool does not upload attachment contents.",

            "The tool does not execute or extract attachments.",

            "A missing VirusTotal report does not mean an "
            "indicator is safe."

        ]

    }


# ============================================================
# MARKDOWN REPORT GENERATION
# ============================================================

def md_safe(value):

    return (

        str(value)

        .replace("|", "\\|")

        .replace("`", "\\`")

        .replace("\n", " ")

        .strip()

    )


def format_addresses(addresses):

    formatted = []

    for item in addresses:

        name = item["display_name"]

        address = item["address"]

        if name:

            formatted.append(
                f"{name} <{address}>"
            )

        else:

            formatted.append(address)

    return "; ".join(formatted) or "Not provided"


def generate_report(data):

    headers = data["headers"]

    lines = [

        "# Phishing Email Analysis Report",

        "",

        f"**Project Version:** {data['version']}",

        f"**Source File:** {md_safe(data['source_file'])}",

        f"**Analysis Time (UTC):** {data['analyzed_at_utc']}",

        f"**VirusTotal Enabled:** {data['virustotal_enabled']}",

        "",

        "## 1. Email Information",

        "",

        f"- **From:** {md_safe(format_addresses(headers['from']))}",

        f"- **To:** {md_safe(format_addresses(headers['to']))}",

        f"- **Reply-To:** {md_safe(format_addresses(headers['reply_to']))}",

        f"- **Return-Path:** {md_safe(format_addresses(headers['return_path']))}",

        f"- **Subject:** {md_safe(headers['subject'])}",

        f"- **Date:** {md_safe(headers['date'])}",

        f"- **Message-ID:** {md_safe(headers['message_id'])}",

        "",

        "## 2. Authentication Results",

        "",

        "| Method | Reported Result |",

        "|---|---|"

    ]

    for result in data["authentication_results"]:

        lines.append(

            f"| {result['method'].upper()} "
            f"| {result['result']} |"

        )

    if not data["authentication_results"]:

        lines.append(
            "| No results found | Not available |"
        )

    lines.extend([

        "",

        "> Authentication results are observed header values "
        "and have not been independently verified.",

        "",

        "## 3. URL Analysis",

        "",

        "| Defanged URL | Domain | Source |",

        "|---|---|---|"

    ])

    for url in data["urls"]:

        lines.append(

            f"| {md_safe(url['url'])} "
            f"| {md_safe(url['domain'])} "
            f"| {url['source']} |"

        )

    if not data["urls"]:

        lines.append(
            "| None found | None | None |"
        )

    lines.extend([

        "",

        "## 4. Attachment Analysis",

        "",

        "| Filename | MIME Type | Size | SHA-256 | Extension Review |",

        "|---|---|---:|---|---|"

    ])

    for attachment in data["attachments"]:

        review = (

            "Review required"

            if attachment["risky_extension"]

            else "No extension flag"

        )

        lines.append(

            f"| {md_safe(attachment['filename'])} "
            f"| {md_safe(attachment['content_type'])} "
            f"| {attachment['size_bytes']} bytes "
            f"| `{attachment['sha256']}` "
            f"| {review} |"

        )

    if not data["attachments"]:

        lines.append(
            "| No attachments | - | - | - | - |"
        )

    # VirusTotal section

    lines.extend([

        "",

        "## 5. VirusTotal Reputation Results",

        "",

        "### URL Reputation",

        ""

    ])

    for url in data["urls"]:

        vt = url.get("virustotal")

        if not vt:

            continue

        lines.append(f"**{md_safe(url['url'])}**")

        lines.append(
            f"- Status: {vt['status']}"
        )

        if vt["status"] == "found":

            stats = vt.get(
                "last_analysis_stats", {}
            )

            for key in (
                "malicious",
                "suspicious",
                "harmless",
                "undetected"
            ):

                lines.append(
                    f"- {key.capitalize()}: {stats.get(key, 0)}"
                )

            lines.append(
                f"- Report: {vt.get('permalink')}"
            )

        lines.append("")

    if not data["virustotal_enabled"]:

        lines.append(
            "VirusTotal lookups were not enabled."
        )

    elif not any(
        url.get("virustotal")
        for url in data["urls"]
    ):

        lines.append(
            "No URL reputation results available."
        )

    lines.extend([

        "",

        "### Attachment Hash Reputation",

        ""

    ])

    for attachment in data["attachments"]:

        vt = attachment.get("virustotal")

        if not vt:

            continue

        lines.append(
            f"**{md_safe(attachment['filename'])}**"
        )

        lines.append(
            f"- SHA-256: `{attachment['sha256']}`"
        )

        lines.append(
            f"- Status: {vt['status']}"
        )

        if vt["status"] == "found":

            stats = vt.get(
                "last_analysis_stats", {}
            )

            for key in (
                "malicious",
                "suspicious",
                "harmless",
                "undetected"
            ):

                lines.append(
                    f"- {key.capitalize()}: {stats.get(key, 0)}"
                )

            lines.append(
                f"- Report: {vt.get('permalink')}"
            )

        lines.append("")

    # Security findings

    lines.extend([

        "",

        "## 6. Security Findings",

        ""

    ])

    if data["findings"]:

        for index, finding in enumerate(
            data["findings"], 1
        ):

            lines.extend([

                f"### Finding {index}: "
                f"{md_safe(finding['indicator'])}",

                "",

                f"- **Severity:** {finding['severity']}",

                f"- **Details:** {md_safe(finding['details'])}",

                ""

            ])

    else:

        lines.append(
            "No indicators were flagged by the current rules."
        )

    # Limitations and analyst conclusion

    lines.extend([

        "## 7. Limitations",

        ""

    ])

    for limitation in data["limitations"]:

        lines.append(
            f"- {md_safe(limitation)}"
        )

    lines.extend([

        "",

        "## 8. Analyst Conclusion",

        "",

        "Review all collected indicators, email metadata, "
        "authentication results and reputation findings "
        "before making a final phishing or benign classification.",

        "",

        "This report was generated by a laboratory "
        "email analysis toolkit."

    ])

    return "\n".join(lines)


# ============================================================
# COMMAND-LINE INTERFACE
# ============================================================

def main():

    parser = argparse.ArgumentParser(

        description=(
            "Phishing Email Analysis Toolkit v2.0"
        )

    )

    parser.add_argument(

        "email_file",

        type=Path,

        help="Path to the .eml email file"

    )

    parser.add_argument(

        "--output",

        type=Path,

        default=Path("output"),

        help="Output directory for generated reports"

    )

    parser.add_argument(

        "--virustotal",

        action="store_true",

        help="Enable VirusTotal reputation lookups"

    )

    args = parser.parse_args()

    # Validate input file

    if not args.email_file.is_file():

        parser.error(
            f"Email file not found: {args.email_file}"
        )

    # Optional VirusTotal configuration

    vt_client = None

    if args.virustotal:

        api_key = os.getenv(
            "VIRUSTOTAL_API_KEY"
        )

        if not api_key:

            parser.error(
                "VIRUSTOTAL_API_KEY environment variable "
                "is missing."
            )

        vt_client = VirusTotalClient(api_key)

    try:

        args.output.mkdir(
            parents=True,
            exist_ok=True
        )

        print("\nStarting email analysis...")

        results = parse_email(
            args.email_file,
            vt_client=vt_client
        )

        json_path = (
            args.output / "analysis.json"
        )

        report_path = (
            args.output / "report.md"
        )

        json_path.write_text(

            json.dumps(
                results,
                indent=4,
                ensure_ascii=False
            ),

            encoding="utf-8"

        )

        report_path.write_text(

            generate_report(results),

            encoding="utf-8"

        )

        print("\nEmail analysis completed.")

        print(
            f"Project version: {results['version']}"
        )

        print(
            f"Findings: {len(results['findings'])}"
        )

        print(
            f"URLs: {len(results['urls'])}"
        )

        print(
            f"Attachments: {len(results['attachments'])}"
        )

        print(
            f"VirusTotal enabled: {results['virustotal_enabled']}"
        )

        print(f"\nJSON report: {json_path}")

        print(f"Markdown report: {report_path}")

    except (OSError, ValueError) as error:

        parser.exit(
            1,
            f"\nAnalysis failed: {error}\n"
        )


if __name__ == "__main__":

    main()
