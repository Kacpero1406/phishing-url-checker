from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
import unicodedata
from dataclasses import asdict, dataclass, field
from pathlib import Path
from urllib.parse import unquote, urlsplit

BRANDS = {
    "allegro": {"allegro.pl", "allegrolokalnie.pl"},
    "inpost": {"inpost.pl"},
    "mbank": {"mbank.pl"},
    "pkobp": {"pkobp.pl"},
    "santander": {"santander.pl", "santander.com"},
    "olx": {"olx.pl"},
    "paypal": {"paypal.com"},
    "google": {"google.com", "google.pl"},
    "microsoft": {"microsoft.com"},
    "facebook": {"facebook.com"},
    "netflix": {"netflix.com"},
    "apple": {"apple.com"},
}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rebrand.ly"}
RISKY_TLDS = {"top", "xyz", "icu", "click", "buzz", "cfd", "sbs", "cyou", "rest", "zip", "mov"}
SECOND_LEVEL = {"com", "net", "org", "edu", "gov", "co", "waw", "info"}
LURES = ("login", "logowanie", "verify", "weryfikacja", "doplata", "platnosc", "konto", "secure", "update", "odbierz")
LOOKALIKE = str.maketrans("035$@", "oessa")
CYRILLIC = str.maketrans("асеорхуіј", "aceopxyij")


@dataclass
class Report:
    url: str
    host: str
    score: int = 0
    reasons: list[str] = field(default_factory=list)

    @property
    def verdict(self) -> str:
        return "wysokie ryzyko" if self.score >= 60 else "podejrzany" if self.score >= 25 else "brak oznak phishingu"

    def add(self, points: int, reason: str) -> None:
        self.score = min(100, self.score + points)
        self.reasons.append(reason)


def registered_domain(host: str) -> str:
    parts = host.split(".")
    size = 3 if len(parts) > 2 and len(parts[-1]) == 2 and parts[-2] in SECOND_LEVEL else 2
    return ".".join(parts[-size:])


def distance(a: str, b: str) -> int:
    row = list(range(len(b) + 1))
    for i, x in enumerate(a, 1):
        previous, row[0] = row[0], i
        for j, y in enumerate(b, 1):
            previous, row[j] = row[j], min(row[j] + 1, row[j - 1] + 1, previous + (x != y))
    return row[-1]


def decode_host(host: str) -> str:
    labels = []
    for label in host.split("."):
        if label.startswith("xn--"):
            try:
                label = label[4:].encode("ascii").decode("punycode")
            except UnicodeError:
                pass
        labels.append(label)
    return ".".join(labels)


def skeletons(text: str) -> set[str]:
    plain = unicodedata.normalize("NFKD", text.translate(CYRILLIC))
    plain = "".join(c for c in plain if not unicodedata.combining(c)).replace("ł", "l")
    plain = plain.replace("rn", "m").replace("vv", "w").translate(LOOKALIKE)
    return {plain.replace("1", "l"), plain.replace("1", "i")}


def find_brand(host: str) -> str | None:
    domain = registered_domain(host)
    if any(domain in domains for domains in BRANDS.values()):
        return None
    tokens = {t for t in re.split(r"[.\-]", host) if t}
    for token in tokens:
        for plain in sorted(skeletons(token)):
            for brand in BRANDS:
                if plain == brand or (len(brand) >= 6 and (brand in plain or distance(plain, brand) == 1)):
                    return brand
    return None


def analyze(url: str) -> Report:
    text = url.strip()
    if not re.match(r"^[a-z][a-z0-9+.\-]*://", text, re.IGNORECASE):
        text = "http://" + text
        has_scheme = False
    else:
        has_scheme = True
    parts = urlsplit(text)
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        raise ValueError("To nie jest poprawny adres strony")
    port = parts.port
    host = decode_host(parts.hostname.rstrip("."))
    report = Report(url.strip(), host)

    try:
        ipaddress.ip_address(host)
        report.add(35, "Adres IP zamiast nazwy domeny")
        is_ip = True
    except ValueError:
        is_ip = False

    if parts.username is not None:
        report.add(40, "Znak @ ukrywa prawdziwy adres strony")
    if not is_ip:
        if brand := find_brand(host):
            report.add(50, f"Nazwa marki w obcej domenie: {brand}")
        if any(ord(c) > 127 for c in host):
            report.add(15, "Nietypowe znaki w nazwie domeny")
        domain = registered_domain(host)
        if domain in SHORTENERS:
            report.add(25, "Skrócony link ukrywa cel")
        if domain.rsplit(".", 1)[-1] in RISKY_TLDS:
            report.add(15, "Końcówka domeny często używana w oszustwach")
        if host.count(".") - domain.count(".") >= 3:
            report.add(15, "Bardzo dużo subdomen")
        if domain.count("-") >= 2:
            report.add(10, "Wiele myślników w domenie")
    if has_scheme and parts.scheme.lower() == "http":
        report.add(10, "Brak szyfrowania HTTPS")
    if port not in (None, 80, 443):
        report.add(10, f"Nietypowy port: {port}")
    path = unquote(f"{host}{parts.path}?{parts.query}").lower()
    known = not is_ip and any(registered_domain(host) in domains for domains in BRANDS.values())
    if not known and (found := [word for word in LURES if word in path]):
        report.add(15, f"Słowa typowe dla wyłudzeń: {', '.join(found)}")
    return report


def print_report(report: Report, indent: str = "") -> None:
    print(f"{indent}{report.url}\n{indent}  {report.verdict} ({report.score}/100)")
    for reason in report.reasons:
        print(f"{indent}  - {reason}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Ocena podejrzanych linków i wiadomości (bez otwierania ich)")
    parser.add_argument("urls", nargs="*", metavar="LINK")
    parser.add_argument("--file", type=Path, metavar="PLIK", help="lista linków, jeden w wierszu")
    parser.add_argument("--mail", type=Path, metavar="PLIK.eml", help="sprawdź zapisaną wiadomość e-mail")
    parser.add_argument("--json", action="store_true", help="wynik jako JSON")
    args = parser.parse_args(argv)
    urls = list(args.urls)
    mail = None
    try:
        if args.file:
            urls += [line.strip() for line in args.file.read_text(encoding="utf-8").splitlines() if line.strip()]
        if args.mail:
            from phishing_mail import analyze_mail

            mail = analyze_mail(args.mail.read_bytes())
    except (OSError, UnicodeError) as error:
        print(f"Błąd: {error}", file=sys.stderr)
        return 2
    if not urls and mail is None:
        parser.error("podaj link, --file albo --mail")
    reports = []
    for url in urls:
        try:
            reports.append(analyze(url))
        except ValueError as error:
            print(f"{url}: {error}", file=sys.stderr)
            return 2
    if args.json:
        data = {"links": [asdict(r) | {"verdict": r.verdict} for r in reports]}
        if mail:
            data["mail"] = asdict(mail) | {"verdict": mail.verdict}
        print(json.dumps(data, ensure_ascii=False, indent=2))
    else:
        for r in reports:
            print_report(r)
        if mail:
            clean = "".join(c if c.isprintable() else "?" for c in f"{mail.sender} | {mail.subject}")
            print(f"{clean}\n  {mail.verdict} ({mail.score}/100)")
            for reason in mail.reasons:
                print(f"  - {reason}")
            for link in mail.links:
                print_report(link, "    ")
    scores = [r.score for r in reports] + ([mail.score] if mail else [])
    return 1 if any(score >= 25 for score in scores) else 0


if __name__ == "__main__":
    sys.exit(main())
