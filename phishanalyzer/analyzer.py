"""Turn a parsed email into findings, a score and a verdict."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from email.utils import parseaddr
from pathlib import Path

from .parser import Attachment, ParsedEmail, load_email
from .urls import (
    BRANDS,
    SUSPICIOUS_TLDS,
    analyze_url,
    domain_from_text,
    extract_urls,
    registered_domain,
)

SEVERITY_WEIGHTS = {"low": 1, "medium": 3, "high": 7, "critical": 12}
SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}
SEVERITY_LABELS = {"low": "BAJO", "medium": "MEDIO", "high": "ALTO", "critical": "CRÍTICO"}

_AUTH_RE = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-z]+)", re.IGNORECASE)

URGENCY_TERMS = (
    "urgente",
    "actúa ahora",
    "verifica tu cuenta",
    "verifique su cuenta",
    "contraseña",
    "suspendida",
    "bloqueada",
    "último aviso",
    "haz clic aquí",
    "inicia sesión",
    "urgent",
    "verify your account",
    "password",
    "suspended",
    "immediately",
    "click here",
    "log in now",
    "final notice",
    "your account will be",
)

EXECUTABLE_EXTENSIONS = frozenset(
    {
        "exe", "scr", "bat", "cmd", "com", "pif", "js", "jse", "vbs", "vbe",
        "wsf", "wsh", "ps1", "jar", "msi", "hta", "lnk", "iso", "img", "vhd",
    }
)
MACRO_EXTENSIONS = frozenset({"docm", "xlsm", "pptm", "dotm", "xlam", "ppam"})
ARCHIVE_EXTENSIONS = frozenset({"zip", "rar", "7z", "tar", "gz", "cab"})
MARKUP_EXTENSIONS = frozenset({"html", "htm", "xhtml", "svg", "xml"})


@dataclass(frozen=True)
class Finding:
    severity: str  # low | medium | high | critical
    category: str  # headers | auth | content | urls | attachments
    message: str
    evidence: str | None = None

    def as_dict(self) -> dict:
        return asdict(self)


@dataclass
class Report:
    path: str
    subject: str
    from_display: str
    from_address: str
    score: int
    verdict: str  # low | medium | high | critical
    findings: list[Finding]
    urls: list[str]
    attachments: list[Attachment]

    def as_dict(self) -> dict:
        return {
            "path": self.path,
            "subject": self.subject,
            "from": {"display": self.from_display, "address": self.from_address},
            "score": self.score,
            "verdict": self.verdict,
            "findings": [finding.as_dict() for finding in self.findings],
            "urls": self.urls,
            "attachments": [asdict(attachment) for attachment in self.attachments],
        }


def verdict_for(score: int) -> str:
    if score <= 2:
        return "low"
    if score <= 9:
        return "medium"
    if score <= 19:
        return "high"
    return "critical"


def analyze_file(path: Path | str) -> Report:
    path = Path(path)
    return analyze_email(load_email(path), str(path))


def analyze_email(parsed: ParsedEmail, path: str = "<email>") -> Report:
    from_raw = _first(parsed.headers, "from") or ""
    from_display, from_address = parseaddr(from_raw)
    from_domain = _domain_of(from_address)

    findings: list[Finding] = []
    findings.extend(_header_findings(parsed, from_display, from_address, from_domain))
    findings.extend(_auth_findings(parsed.headers))
    findings.extend(_content_findings(parsed))
    url_findings, urls = _url_findings(parsed, from_domain)
    findings.extend(url_findings)
    findings.extend(_attachment_findings(parsed.attachments))

    score = sum(SEVERITY_WEIGHTS[finding.severity] for finding in findings)
    findings.sort(key=lambda item: SEVERITY_RANK[item.severity], reverse=True)
    return Report(
        path=path,
        subject=parsed.subject,
        from_display=from_display,
        from_address=from_address,
        score=score,
        verdict=verdict_for(score),
        findings=findings,
        urls=urls,
        attachments=parsed.attachments,
    )


def _first(headers: dict[str, list[str]], name: str) -> str | None:
    values = headers.get(name)
    return values[0] if values else None


def _domain_of(address: str) -> str | None:
    if not address or "@" not in address:
        return None
    domain = address.rsplit("@", 1)[1].strip().strip(">").lower()
    return domain or None


def _header_findings(
    parsed: ParsedEmail, display: str, address: str, domain: str | None
) -> list[Finding]:
    findings: list[Finding] = []
    if not address:
        findings.append(
            Finding("medium", "headers", "No se pudo leer una dirección en el remitente (From)")
        )
        return findings

    if "@" in display:
        _, shown = parseaddr(display)
        if shown and shown.lower() != address.lower():
            findings.append(
                Finding(
                    "high",
                    "headers",
                    "El nombre mostrado contiene un correo distinto al real",
                    f"{display} vs {address}",
                )
            )

    lowered_display = display.lower()
    for brand, brand_domain in BRANDS.items():
        if brand in lowered_display and domain and not (
            domain == brand_domain or domain.endswith("." + brand_domain)
        ):
            findings.append(
                Finding(
                    "medium",
                    "headers",
                    f"El remitente dice ser de {brand!r} pero usa el dominio {domain}",
                    brand_domain,
                )
            )
            break

    if domain and any(label.startswith("xn--") for label in domain.split(".")):
        findings.append(
            Finding(
                "high",
                "headers",
                "El dominio del remitente usa punycode (posible homóglifo)",
                domain,
            )
        )

    if domain:
        tld = domain.rsplit(".", 1)[-1]
        if tld in SUSPICIOUS_TLDS:
            findings.append(
                Finding(
                    "medium",
                    "headers",
                    f"El remitente usa un TLD sospechoso: .{tld}",
                    domain,
                )
            )

    for header_name, label in (("return-path", "Return-Path"), ("reply-to", "Reply-To")):
        value = _first(parsed.headers, header_name)
        if not value:
            continue
        _, other_address = parseaddr(value)
        other_domain = _domain_of(other_address)
        if other_domain and domain and other_domain != domain:
            findings.append(
                Finding(
                    "medium",
                    "headers",
                    f"El {label} usa un dominio distinto al remitente",
                    f"{other_domain} != {domain}",
                )
            )
    return findings


def _auth_findings(headers: dict[str, list[str]]) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()

    for value in headers.get("authentication-results", []):
        for mechanism, result in _AUTH_RE.findall(value):
            key = (mechanism.lower(), result.lower())
            if key in seen:
                continue
            seen.add(key)
            findings.extend(_auth_result_finding(*key))

    for value in headers.get("received-spf", []):
        result = value.strip().split(" ")[0].strip("()").lower()
        key = ("spf", result)
        if key in seen:
            continue
        seen.add(key)
        findings.extend(_auth_result_finding(*key))
    return findings


def _auth_result_finding(mechanism: str, result: str) -> list[Finding]:
    label = mechanism.upper()
    if result in {"fail", "permerror"}:
        return [Finding("high", "auth", f"{label} = {result} (falló la autenticación del remitente)")]
    if result in {"softfail", "temperror"}:
        return [Finding("medium", "auth", f"{label} = {result} (autenticación dudosa)")]
    if result in {"none", "neutral", "policy"}:
        return [Finding("low", "auth", f"{label} = {result} (sin autenticación)")]
    return []


def _content_findings(parsed: ParsedEmail) -> list[Finding]:
    findings: list[Finding] = []
    text = (parsed.subject + "\n" + parsed.text_body).lower()
    hits = [term for term in URGENCY_TERMS if term in text]
    if hits:
        findings.append(
            Finding(
                "low",
                "content",
                "Usa lenguaje de urgencia o presión",
                ", ".join(hits[:5]),
            )
        )

    if re.search(
        r"<input\b[^>]*type\s*=\s*[\"']?password", parsed.html_body, re.IGNORECASE
    ):
        findings.append(
            Finding(
                "critical",
                "content",
                "El correo pide una contraseña en un formulario incrustado",
            )
        )
    elif re.search(r"<form\b", parsed.html_body, re.IGNORECASE):
        findings.append(
            Finding("high", "content", "El correo incluye un formulario HTML")
        )
    return findings


def _url_findings(
    parsed: ParsedEmail, from_domain: str | None
) -> tuple[list[Finding], list[str]]:
    extracted = extract_urls(parsed.text_body, parsed.html_body)
    findings: list[Finding] = []
    unique_urls: list[str] = []
    seen_findings: set[tuple[str, str]] = set()

    for item in extracted:
        if item.url not in unique_urls:
            unique_urls.append(item.url)
        for url_finding in analyze_url(item.url, from_domain):
            key = (url_finding.url, url_finding.reason)
            if key in seen_findings:
                continue
            seen_findings.add(key)
            findings.append(
                Finding(url_finding.severity, "urls", url_finding.reason, url_finding.url)
            )

    for item in extracted:
        if item.source != "html" or not item.anchor_text:
            continue
        shown = domain_from_text(item.anchor_text)
        real = _host_of(item.url)
        if shown and real and registered_domain(shown) != registered_domain(real):
            findings.append(
                Finding(
                    "high",
                    "urls",
                    "El texto del enlace muestra un dominio distinto al destino real",
                    f"{shown} -> {real}",
                )
            )
    return findings, unique_urls


def _host_of(url: str) -> str | None:
    from urllib.parse import urlsplit

    candidate = url if "://" in url else "http://" + url
    try:
        return (urlsplit(candidate).hostname or "").lower() or None
    except ValueError:
        return None


def _attachment_findings(attachments: list[Attachment]) -> list[Finding]:
    findings: list[Finding] = []
    for attachment in attachments:
        name = attachment.filename
        lowered = name.lower()
        extension = lowered.rsplit(".", 1)[-1] if "." in lowered else ""

        if "\u202e" in name or "\u202d" in name:
            findings.append(
                Finding(
                    "high",
                    "attachments",
                    "El nombre del adjunto contiene caracteres de dirección (RTL override)",
                    name,
                )
            )
        if extension in EXECUTABLE_EXTENSIONS:
            findings.append(
                Finding("high", "attachments", f"Adjunto ejecutable: .{extension}", name)
            )
        elif extension in MACRO_EXTENSIONS:
            findings.append(
                Finding("medium", "attachments", f"Documento con macros: .{extension}", name)
            )
        elif extension in MARKUP_EXTENSIONS:
            findings.append(
                Finding(
                    "medium",
                    "attachments",
                    f"Adjunto HTML/XML (puede ser un phishing local): .{extension}",
                    name,
                )
            )
        elif extension in ARCHIVE_EXTENSIONS:
            findings.append(
                Finding("low", "attachments", f"Adjunto comprimido: .{extension}", name)
            )

        if attachment.content_type in {
            "application/x-msdownload",
            "application/x-dosexec",
            "application/x-executable",
        } and extension not in EXECUTABLE_EXTENSIONS:
            findings.append(
                Finding(
                    "high",
                    "attachments",
                    "Tipo MIME ejecutable declarado en el adjunto",
                    attachment.content_type,
                )
            )
    return findings
