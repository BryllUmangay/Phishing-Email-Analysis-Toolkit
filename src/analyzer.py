import argparse
import hashlib
import json
import re

from datetime import datetime, timezone
from email import policy
from email.parser import BytesParser
from email.utils import getaddresses
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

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
    parsed = getaddresses([str(value) for value in raw_values])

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
            content = payload.decode(charset, errors="replace")

        if not isinstance(content, str):
            continue

        body_parts.append(content)

        if content_type == "text/html":
            parser = LinkExtractor()
            parser.feed(content)
            html_links.extend(parser.links)

    return "\n".join(body_parts), html_links
def defang_url(url):

    candidate = url

    if candidate.lower().startswith("www."):
        candidate = "https://" + candidate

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

    return urlunsplit((
        scheme,
        netloc,
        parsed.path,
        parsed.query,
        parsed.fragment
    ))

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
            domain = parsed.hostname

        except ValueError:
            continue

        if not domain:
            continue

        key = candidate.lower()

        if key not in results:
            results[key] = {
                "url": defang_url(candidate),
                "domain": domain.lower(),
                "source": source
            }

    return list(results.values())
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
def analyze_authentication(message):

    headers = message.get_all("Authentication-Results", [])

    authentication_results = []

    for header in headers:

        matches = AUTH_PATTERN.findall(str(header))

        for method, result in matches:

            authentication_results.append({
                "method": method.lower(),
                "result": result.lower()
            })

    return authentication_results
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

    for result in authentication:

        if result["result"] in ("fail", "softfail", "permerror"):

            severity = (
                "High" if result["method"] == "dmarc"
                else "Medium"
            )

            add_finding(
                severity,
                f"{result['method'].upper()} {result['result']}",
                f"Reported {result['method'].upper()} "
                f"result: {result['result']}."
            )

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
def parse_email(email_path):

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

    findings = detect_indicators(
        headers,
        authentication,
        attachments
    )

    return {
        "source_file": email_path.name,
        "analyzed_at_utc": datetime.now(
            timezone.utc
        ).isoformat(),

        "headers": headers,
        "authentication_results": authentication,
        "urls": urls,
        "attachments": attachments,
        "findings": findings,

        "limitations": [
            "Authentication results are read from email headers "
            "and are not independently verified.",
            "The tool does not perform live URL reputation checks.",
            "The tool does not execute or extract attachment files.",
            "Findings are indicators requiring human investigation."
        ]
    }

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
            formatted.append(f"{name} <{address}>")
        else:
            formatted.append(address)

    return "; ".join(formatted) or "Not provided"

def generate_report(data):

    headers = data["headers"]

    lines = [
        "# Phishing Email Analysis Report",
        "",
        f"**Source file:** {md_safe(data['source_file'])}",
        f"**Analysis time (UTC):** {data['analyzed_at_utc']}",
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
        lines.append("| No results found | Not available |")

    lines.extend([
        "",
        "> These are observed header values, not independent "
        "authentication verification.",
        "",
        "## 3. Extracted URLs",
        "",
        "| URL (Defanged) | Domain | Source |",
        "|---|---|---|"
    ])

    for url in data["urls"]:

        lines.append(
            f"| {md_safe(url['url'])} "
            f"| {md_safe(url['domain'])} "
            f"| {url['source']} |"
        )

    if not data["urls"]:
        lines.append("| None found | None | None |")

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
            f"| {attachment['content_type']} "
            f"| {attachment['size_bytes']} bytes "
            f"| `{attachment['sha256']}` "
            f"| {review} |"
        )

    if not data["attachments"]:
        lines.append("| No attachments | - | - | - | - |")

    lines.extend([
        "",
        "## 5. Security Findings",
        ""
    ])

    if data["findings"]:

        for index, finding in enumerate(data["findings"], 1):

            lines.extend([
                f"### Finding {index}: {md_safe(finding['indicator'])}",
                "",
                f"- **Severity:** {finding['severity']}",
                f"- **Details:** {md_safe(finding['details'])}",
                ""
            ])

    else:
        lines.append("No indicators were flagged by the current rules.")

    lines.extend([
        "## 6. Limitations",
        ""
    ])

    for limitation in data["limitations"]:
        lines.append(f"- {md_safe(limitation)}")

    lines.extend([
        "",
        "## 7. Analyst Conclusion",
        "",
        "Review the collected indicators and findings before "
        "making a final phishing or benign classification.",
        "",
        "This report is generated by a laboratory email analysis tool."
    ])

    return "\n".join(lines)

def main():

    parser = argparse.ArgumentParser(
        description="Phishing Email Analysis Toolkit"
    )

    parser.add_argument(
        "email_file",
        type=Path,
        help="Path to the .eml file"
    )

    parser.add_argument(
        "--output",
        type=Path,
        default=Path("output"),
        help="Directory for generated reports"
    )

    args = parser.parse_args()

    if not args.email_file.is_file():

        parser.error(
            f"Email file not found: {args.email_file}"
        )

    try:

        args.output.mkdir(
            parents=True,
            exist_ok=True
        )

        results = parse_email(args.email_file)

        json_path = args.output / "analysis.json"
        report_path = args.output / "report.md"

        json_path.write_text(
            json.dumps(results, indent=4, ensure_ascii=False),
            encoding="utf-8"
        )

        report_path.write_text(
            generate_report(results),
            encoding="utf-8"
        )

        print("\nEmail analysis completed.")
        print(f"Findings: {len(results['findings'])}")
        print(f"URLs: {len(results['urls'])}")
        print(f"Attachments: {len(results['attachments'])}")
        print(f"\nJSON report: {json_path}")
        print(f"Markdown report: {report_path}")

    except (OSError, ValueError) as error:

        parser.exit(
            1,
            f"Analysis failed: {error}\n"
        )

if __name__ == "__main__":
    main()
    