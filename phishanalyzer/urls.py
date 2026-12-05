"""URL extraction and heuristic checks."""

from __future__ import annotations

import html as html_module
import ipaddress
import re
from dataclasses import dataclass
from html.parser import HTMLParser
from urllib.parse import urlsplit

URL_RE = re.compile(r"(?i)\b(?:https?://|www\.)[^\s<>\"'()\[\]]+")
_HTML_TAG_RE = re.compile(r"<[^>]+>")
_DOMAIN_RE = re.compile(r"(?i)\b((?:[a-z0-9-]+\.)+[a-z]{2,})\b")

SHORTENERS = frozenset(
    {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "goo.gl",
        "ow.ly",
        "is.gd",
        "buff.ly",
        "cutt.ly",
        "shorturl.at",
        "rb.gy",
        "tiny.cc",
        "rebrand.ly",
        "s.id",
    }
)

SUSPICIOUS_TLDS = frozenset(
    {
        "tk", "ml", "ga", "cf", "gq", "top", "xyz", "click", "link", "work",
        "support", "rest", "fit", "cam", "buzz", "monster", "sbs", "quest",
        "lol", "icu", "zip", "mov", "country", "stream", "download", "racing",
        "win", "bid", "loan", "review",
    }
)

BRANDS: dict[str, str] = {
    "paypal": "paypal.com",
    "apple": "apple.com",
    "microsoft": "microsoft.com",
    "google": "google.com",
    "amazon": "amazon.com",
    "netflix": "netflix.com",
    "facebook": "facebook.com",
    "instagram": "instagram.com",
    "whatsapp": "whatsapp.com",
    "dhl": "dhl.com",
}

# Common multi-label public suffixes so registered_domain() stays sensible.
_SECOND_LEVEL = frozenset(
    {
        "com.ar", "net.ar", "org.ar", "gob.ar",
        "com.br", "com.mx", "com.co", "com.pe", "com.ve", "com.ec",
        "com.uy", "com.py", "com.bo", "com.do", "com.gt", "com.sv",
        "com.hn", "com.ni", "com.pa", "com.cu",
        "co.uk", "org.uk", "ac.uk", "gov.uk",
        "co.jp", "com.au", "net.au", "org.au", "co.nz", "co.za",
        "co.in", "com.cn", "com.hk", "com.sg", "com.tr",
    }
)


@dataclass(frozen=True)
class ExtractedUrl:
    url: str
    anchor_text: str | None = None
    source: str = "text"  # "text" or "html"


@dataclass(frozen=True)
class UrlFinding:
    url: str
    reason: str
    severity: str


class _LinkParser(HTMLParser):
    """Collect (href, anchor text) pairs from an HTML body."""

    def __init__(self) -> None:
        super().__init__()
        self.links: list[tuple[str, str]] = []
        self._href: str | None = None
        self._text: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "a":
            self._href = dict(attrs).get("href")
            self._text = []

    def handle_data(self, data: str) -> None:
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag == "a" and self._href is not None:
            self.links.append((self._href, "".join(self._text).strip()))
            self._href = None
            self._text = []


def extract_urls(text: str, html: str) -> list[ExtractedUrl]:
    """Extract URLs from plain text and HTML bodies, de-duplicated."""
    found: list[ExtractedUrl] = []
    seen: set[str] = set()

    parser = _LinkParser()
    parser.feed(html)
    for href, anchor in parser.links:
        href = href.strip()
        if not href or href.startswith(("#", "mailto:", "tel:")):
            continue
        if href not in seen:
            seen.add(href)
            found.append(ExtractedUrl(href, anchor or None, "html"))

    plain = html_module.unescape(_HTML_TAG_RE.sub(" ", html)) + "\n" + text
    for match in URL_RE.finditer(plain):
        url = match.group(0).rstrip(".,;:!?")
        if url not in seen:
            seen.add(url)
            found.append(ExtractedUrl(url))
    return found


def domain_from_text(text: str) -> str | None:
    """Return the first domain-looking token in ``text``, if any."""
    match = _DOMAIN_RE.search(text.strip())
    return match.group(1).lower() if match else None


def registered_domain(host: str) -> str:
    """Approximate the registrable domain (``mail.example.co.uk`` -> ``example.co.uk``)."""
    host = host.lower().rstrip(".")
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    if ".".join(labels[-2:]) in _SECOND_LEVEL:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def analyze_url(url: str, sender_domain: str | None = None) -> list[UrlFinding]:
    """Run heuristic checks against a single URL."""
    raw = url.strip()
    lowered = raw.lower()
    if lowered.startswith(("javascript:", "data:", "vbscript:")):
        return [UrlFinding(raw, "El enlace usa un esquema peligroso (javascript/data)", "high")]

    candidate = raw if "://" in raw else "http://" + raw
    try:
        parts = urlsplit(candidate)
    except ValueError:
        return [UrlFinding(raw, "URL con formato inválido", "low")]

    host = (parts.hostname or "").lower().rstrip(".")
    if not host:
        return []

    findings: list[UrlFinding] = []

    if parts.scheme == "http":
        findings.append(UrlFinding(raw, "Conexión sin cifrar (http)", "low"))

    try:
        ipaddress.ip_address(host)
        findings.append(UrlFinding(raw, "El destino es una dirección IP literal", "high"))
    except ValueError:
        pass

    if host.startswith("xn--") or ".xn--" in host:
        findings.append(
            UrlFinding(raw, "Dominio punycode: puede suplantar caracteres (homóglifos)", "high")
        )

    if parts.username or parts.password:
        findings.append(
            UrlFinding(raw, "La URL contiene credenciales embebidas (usuario@host)", "high")
        )

    if parts.port and parts.port not in (80, 443):
        findings.append(UrlFinding(raw, f"Puerto poco habitual: {parts.port}", "low"))

    registered = registered_domain(host)

    for shortener in SHORTENERS:
        if host == shortener or host.endswith("." + shortener):
            findings.append(
                UrlFinding(raw, f"Acortador de URLs: oculta el destino real ({shortener})", "medium")
            )
            break

    tld = host.rsplit(".", 1)[-1]
    if tld in SUSPICIOUS_TLDS:
        findings.append(UrlFinding(raw, f"TLD frecuentemente abusado: .{tld}", "medium"))

    for brand, brand_domain in BRANDS.items():
        if brand in host and not (host == brand_domain or host.endswith("." + brand_domain)):
            findings.append(
                UrlFinding(raw, f"Menciona la marca {brand!r} pero no pertenece a {brand_domain}", "high")
            )
            break

    if host.count(".") >= 4:
        findings.append(
            UrlFinding(raw, "Demasiados subdominios: estructura típica de engaño", "low")
        )

    if sender_domain and registered != registered_domain(sender_domain):
        findings.append(
            UrlFinding(raw, f"El dominio del enlace no coincide con el remitente ({sender_domain})", "low")
        )

    return findings
