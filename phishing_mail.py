from __future__ import annotations

import re
from dataclasses import dataclass, field
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import getaddresses, parseaddr
from html.parser import HTMLParser

from phishing_checker import BRANDS, Report, analyze, registered_domain, skeletons

DANGEROUS = tuple(
    ".exe .scr .js .jse .vbs .wsf .hta .bat .cmd .ps1 .lnk .iso .img .jar .html .htm .svg .docm .xlsm .pptm".split()
)
PRESSURE = (
    "pilne",
    "natychmiast",
    "ostatnie wezwanie",
    "zablokowan",
    "zawieszon",
    "wygasa",
    "urgent",
    "suspended",
    "24 godzin",
)
URL = re.compile(r"https?://[^\s<>\"')\]]+", re.IGNORECASE)
DOMAIN = re.compile(r"^(?:https?://)?((?:[\w-]+\.)+[a-z]{2,})(?:[/?#:]|$)", re.IGNORECASE)


@dataclass
class MailReport:
    sender: str
    subject: str
    score: int = 0
    reasons: list[str] = field(default_factory=list)
    links: list[Report] = field(default_factory=list)

    @property
    def verdict(self) -> str:
        return "wysokie ryzyko" if self.score >= 60 else "podejrzany" if self.score >= 25 else "brak oznak phishingu"

    def add(self, points: int, reason: str) -> None:
        self.score = min(100, self.score + points)
        self.reasons.append(reason)


class LinkParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.links: list[tuple[str, str]] = []
        self._href: str | None = None
        self._text: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "a":
            self._close()
            self._href = dict(attrs).get("href")

    def handle_data(self, data: str) -> None:
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag == "a":
            self._close()

    def _close(self) -> None:
        if self._href:
            self.links.append((self._href.strip(), "".join(self._text).strip()))
        self._href, self._text = None, []


def extract_links(message: EmailMessage) -> list[tuple[str, str]]:
    links = []
    for part in message.walk():
        if part.get_content_type() not in ("text/plain", "text/html") or part.is_attachment():
            continue
        try:
            content = part.get_content()
        except (LookupError, UnicodeError):
            content = (part.get_payload(decode=True) or b"").decode("utf-8", "replace")
        if part.get_content_type() == "text/html":
            parser = LinkParser()
            parser.feed(content)
            parser.close()
            links += parser.links
        else:
            links += [(url.rstrip(".,;:!?"), "") for url in URL.findall(content)]
    return list(dict.fromkeys(links))


def _domain(address: str) -> str:
    return registered_domain(address.rpartition("@")[2].lower().rstrip(".")) if "@" in address else ""


def _check_sender(message: EmailMessage, report: MailReport) -> None:
    name, address = parseaddr(str(message.get("From", "")))
    domain = _domain(address)
    words = {plain for word in re.split(r"[\W_]+", name.lower()) if word for plain in skeletons(word)}
    for brand, domains in BRANDS.items():
        if brand in words and domain not in domains:
            report.add(40, f"Nadawca podaje się za markę {brand}, ale pisze z {domain or 'nieznanej domeny'}")
            break
    shown = _domain(name.strip())
    if shown and shown != domain:
        report.add(40, f"Nazwa nadawcy udaje adres z {shown}, prawdziwa domena to {domain}")
    for _, reply in getaddresses(map(str, message.get_all("Reply-To", []))):
        if domain and _domain(reply) and _domain(reply) != domain:
            report.add(20, f"Odpowiedź trafi do innej domeny: {_domain(reply)}")
            break


def _check_authentication(message: EmailMessage, report: MailReport) -> None:
    header = str(next(iter(message.get_all("Authentication-Results", [])), "")).lower()
    results = dict(re.findall(r"\b(spf|dkim|dmarc)\s*=\s*(\w+)", header))
    failed = [
        name.upper() for name in ("spf", "dkim", "dmarc") if results.get(name) in ("fail", "softfail", "permerror")
    ]
    if failed:
        report.add(35 if "DMARC" in failed else 20, f"Serwer nie potwierdził nadawcy: {', '.join(failed)}")


def analyze_mail(raw: bytes) -> MailReport:
    message = BytesParser(policy=policy.default).parsebytes(raw)
    subject = str(message.get("Subject", ""))
    report = MailReport(str(message.get("From", "")), subject)
    _check_sender(message, report)
    _check_authentication(message, report)
    if found := [word for word in PRESSURE if word in subject.lower()]:
        report.add(10, f"Temat wywołuje pośpiech: {', '.join(found)}")
    for part in message.iter_attachments():
        filename = (part.get_filename() or "").lower()
        if filename.endswith(DANGEROUS):
            report.add(35, f"Niebezpieczny załącznik: {filename}")
    for href, text in extract_links(message):
        try:
            link = analyze(href)
        except ValueError:
            continue
        if (shown := DOMAIN.match(text)) and registered_domain(shown[1].lower()) != registered_domain(link.host):
            link.add(50, f"Tekst linku pokazuje {shown[1].lower()}, a prowadzi do {link.host}")
        report.links.append(link)
    if worst := max((link.score for link in report.links), default=0):
        if worst >= 25:
            report.add(worst, f"Podejrzane linki: {sum(link.score >= 25 for link in report.links)}")
    return report
