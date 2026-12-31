"""Check a saved email (.eml) for signs of phishing.

Usage: python phish_check.py message.eml
Nothing is opened, clicked or sent to the internet.
"""
import re
import sys
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser
from ipaddress import ip_address
from pathlib import Path
from urllib.parse import urlsplit

RISKY_FILES = {".exe", ".scr", ".js", ".vbs", ".hta", ".lnk", ".iso", ".img", ".bat", ".cmd", ".ps1", ".jar",
               ".docm", ".xlsm", ".html", ".htm", ".svg"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "rebrand.ly", "ow.ly"}
PRESSURE = re.compile(r"\b(urgent|immediately|within \d+ hours|suspended|final notice|verify your account|"
                      r"unusual activity|avoid cancellation|act now)\b", re.I)


def base_domain(host):
    """'mail.bank.co.za' -> 'bank.co.za'

    shortcut: knows common second-level names only, use the Public Suffix List if this misjudges a domain
    """
    labels = host.lower().strip(".").split(".")
    keep = 3 if len(labels) > 2 and len(labels[-1]) == 2 and labels[-2] in {"co", "com", "org", "net", "gov", "ac"} else 2
    return ".".join(labels[-keep:])


def address_domain(header):
    address = parseaddr(str(header or ""))[1]
    return base_domain(address.rpartition("@")[2]) if "@" in address else ""


def host_of(url):
    try:
        return urlsplit(url if "://" in url else "//" + url).hostname or ""
    except ValueError:
        return ""


def defang(text):
    return re.sub(r"http", "hxxp", text, flags=re.I).replace(".", "[.]")


class Links(HTMLParser):
    """Collect (address, visible text) for every link."""

    def __init__(self):
        super().__init__()
        self.links, self.href, self.text, self.words = [], None, "", []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self.href, self.text = dict(attrs).get("href") or "", ""

    def handle_data(self, data):
        self.words.append(data)
        if self.href is not None:
            self.text += data

    def handle_endtag(self, tag):
        if tag == "a" and self.href is not None:
            self.links.append((self.href.strip(), self.text.strip()))
            self.href = None


def read_body(message):
    links, words = [], [str(message["Subject"] or "")]
    for part in message.walk():
        if part.get_content_type() not in ("text/plain", "text/html") or part.get_filename():
            continue
        text = part.get_payload(decode=True).decode("utf-8", "replace")
        if part.get_content_type() == "text/html":
            parser = Links()
            parser.feed(text)
            links += parser.links
            words += parser.words
        else:
            links += [(url, url) for url in re.findall(r"https?://[^\s<>\"]+", text)]
            words.append(text)
    return links, " ".join(words)


def check_sender(message):
    sender = address_domain(message["From"])
    # Only the first header is used: the receiving server adds it on top, and older ones could be forged.
    results = str((message.get_all("Authentication-Results") or [""])[0]).lower()
    for name in ("spf", "dkim", "dmarc"):
        match = re.search(rf"\b{name}=(\w+)", results)
        if match and match[1] in ("fail", "softfail", "permerror"):
            yield (3 if name == "dmarc" else 2), f"{name.upper()} check result: {match[1]}"
    if not results:
        yield 1, "No SPF, DKIM or DMARC results in the headers"
    for header, points in (("Reply-To", 2), ("Return-Path", 1)):
        other = address_domain(message[header])
        if other and sender and other != sender:
            yield points, f"{header} uses a different domain: {defang(other)} (sender: {defang(sender)})"
    shown = re.search(r"@([\w.-]+)", parseaddr(str(message["From"] or ""))[0])
    if shown and base_domain(shown[1]) != sender:
        yield 3, f"Display name shows another address: {defang(shown[1])}"


def check_links(links):
    for url, text in links:
        host = host_of(url)
        if not host or not url.lower().startswith("http"):
            continue
        shown = re.match(r"(?:https?://)?((?:[\w-]+\.)+[a-z]{2,})(?:[/\s]|$)", text, re.I)
        if shown and base_domain(shown[1]) != base_domain(host):
            yield 3, f"Link says {defang(shown[1])} but opens {defang(host)}"
        try:
            ip_address(host)
            yield 3, f"Link goes to a bare IP address: {defang(host)}"
        except ValueError:
            pass
        if "xn--" in host:
            yield 2, f"Link uses look-alike letters (punycode): {defang(host)}"
        if base_domain(host) in SHORTENERS:
            yield 1, f"Shortened link hides the destination: {defang(host)}"


def check_attachments(message):
    for part in message.walk():
        name = part.get_filename()
        if not name:
            continue
        suffixes = [s.lower() for s in Path(name).suffixes]
        if suffixes and suffixes[-1] in RISKY_FILES:
            yield 3, f"Risky attachment type: {name}"
            if len(suffixes) > 1 and suffixes[-2] in (".pdf", ".docx", ".xlsx", ".jpg", ".png"):
                yield 2, f"Attachment pretends to be a {suffixes[-2]} file: {name}"


def analyze(data):
    message = BytesParser(policy=policy.default).parsebytes(data)
    links, words = read_body(message)
    findings = [*check_sender(message), *check_links(links), *check_attachments(message)]
    pressure = sorted({m.lower() for m in PRESSURE.findall(words)})
    if pressure:
        findings.append((1, f"Pressure language: {', '.join(pressure)}"))
    findings = sorted(set(findings), key=lambda f: (-f[0], f[1]))
    score = sum(points for points, _ in findings)
    verdict = "LIKELY PHISHING" if score >= 6 else "SUSPICIOUS" if score >= 3 else "NO STRONG SIGNS"
    return message, verdict, score, findings


def main(path):
    try:
        message, verdict, score, findings = analyze(Path(path).read_bytes())
    except OSError as error:
        sys.exit(f"Cannot read {path}: {error.strerror}")
    print(f"From:    {message['From']}\nSubject: {message['Subject']}\nVerdict: {verdict} (score {score})\n")
    for points, text in findings:
        print(f"  +{points}  {text}")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])
