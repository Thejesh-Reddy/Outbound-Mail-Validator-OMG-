"""Bounded URL inspection with offline threat intelligence; never fetches destinations."""
from __future__ import annotations

import logging
import hashlib
import base64
from urllib.parse import parse_qsl
import ipaddress
import json
import time
import threading
import unicodedata
from urllib.parse import unquote
import os
import re
import warnings
from urllib.parse import urlparse, urlsplit

import idna
from bs4 import BeautifulSoup, MarkupResemblesLocatorWarning

_LOG = logging.getLogger(__name__)
_MAX_URLS = 200
_MAX_BODY = 2_000_000
_MAX_URL_LENGTH = 8192


# A body that is only a URL is still valid email text. BeautifulSoup warns when
# input resembles a URL/filename; that warning is irrelevant to link inspection.
def _parse_document(value):
    # Scope the warning filter to parsing, including unittest warning overrides.
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", MarkupResemblesLocatorWarning)
        return BeautifulSoup(value, "html.parser")


# Extract explicit HTTP(S) and bare www. links from email text.
URL_PATTERN = re.compile(
    r"""(?<![A-Za-z0-9@.])"""
    r"""(?:"""
    r"""(?:https?|hxxps?)(?::|\[:\])//[^\s<>"']+"""
    r"""|(?:javascript|vbscript|data|file|filesystem):[^\s<>"\']+"""
    r"""|(?:ftp|ftps)://[^\s<>"']+"""
    r"""|//[^\s<>"']+"""
    r"""|(?:[a-z0-9-]+\.)+(?:example|invalid|test|localhost)(?:[/?#][^\s<>"']*)?"""
    r"""|(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|org|net|edu|gov|io|co|in|uk|info|biz|xyz|app|dev|ai|me)(?![a-z0-9@.-])(?:[/?#][^\s<>"']*)?"""
    r"""|www(?:\.|\[\.\])[^\s<>"']+"""
    r"""|(?:[a-z0-9-]+\[\.\])+[a-z]{2,63}(?:[/?#][^\s<>"']*)?"""
    r""")""",
    re.IGNORECASE,
)

# Punctuation that commonly follows a URL inside a sentence.
TRAILING_PUNCTUATION = ".,;:!?)]}"

# Schemes that are legitimate links in email and have no network destination.
BENIGN_SCHEMES = frozenset({
    "mailto", "tel", "sms", "cid", "mid", "callto", "calendar",
})

# Schemes that can execute or inline active content. A link using one of
# these in outbound mail is unambiguously hostile.
DANGEROUS_SCHEMES = frozenset({
    "javascript", "vbscript", "file", "filesystem", "data",
})

# Severity metadata for every finding this module can emit. The scoring
# engine consumes these fields directly; omitting them silently downgrades a
# finding to LOW.
FINDING_SEVERITIES = {
    "INSECURE_HTTP_URL": "MEDIUM",
    "DOCUMENTATION_IP": "HIGH",
    "NONSTANDARD_URL_PORT": "MEDIUM",
    "LOOKALIKE_DOMAIN": "HIGH",
    "DECEPTIVE_SUBDOMAIN": "HIGH",
    "MIXED_SCRIPT_DOMAIN": "MEDIUM",
    "DOUBLE_ENCODED_URL": "MEDIUM",
    "NESTED_REDIRECT_URL": "MEDIUM",
    "ENCODED_URL_DESTINATION": "MEDIUM",
    "SENSITIVE_URL_TOKEN": "MEDIUM",
    "EXCESSIVE_URL_LENGTH": "MEDIUM",
    "SUSPICIOUS_ARCHIVE_DOWNLOAD": "MEDIUM",
    "SUSPICIOUS_URL_PATH": "MEDIUM",
    "RESERVED_INVALID_DOMAIN": "HIGH",
    "RESERVED_EXAMPLE_DOMAIN": "MEDIUM",
    "OBFUSCATED_URL": "MEDIUM",
    "NONPUBLIC_IP": "MEDIUM",
    "AMBIGUOUS_URL": "HIGH",
    "SUSPICIOUS_DOWNLOAD": "MEDIUM",
    "REDIRECT_PARAMETER": "MEDIUM",
    "KNOWN_MALICIOUS_URL": "CRITICAL",
    "URL_REPUTATION_UNVERIFIED": "MEDIUM",
    "URL_LIMIT_EXCEEDED": "HIGH",
    "DANGEROUS_URL_SCHEME": "CRITICAL",
    "NON_HTTP_LINK": "MEDIUM",
    "MALFORMED_URL": "HIGH",
    "INVALID_HOSTNAME": "HIGH",
    "INSECURE_LOGIN_URL": "MEDIUM",
    "IP_ADDRESS_LINK": "MEDIUM",
    "URL_CREDENTIALS_PRESENT": "HIGH",
    "LINK_TEXT_MISMATCH": "HIGH",
    "IDN_HOSTNAME": "LOW",
    "SHORTENED_URL": "MEDIUM",
    "ACCOUNT_UPDATE_LINK_REVIEW": "MEDIUM",
    "PAYMENT_UPDATE_LINK_REVIEW": "MEDIUM",
}


def _finding(code, message, *, confirmed=False):
    finding = {
        "code": code,
        "category": "SUSPICIOUS_LINK",
        "severity": FINDING_SEVERITIES.get(code, "MEDIUM"),
        "message": message,
    }
    finding["confirmed"] = bool(confirmed)
    return finding


def _normalize_visible_link(value: str) -> str:
    """Normalize defanged URLs for structural inspection only."""

    value = (value or "").strip()

    value = re.sub(
        r"^hxxps(?=[:\[])",
        "https",
        value,
        flags=re.IGNORECASE,
    )

    value = re.sub(
        r"^hxxp(?=[:\[])",
        "http",
        value,
        flags=re.IGNORECASE,
    )

    value = value.replace("[:]", ":")
    value = value.replace("[.]", ".")

    if value.lower().startswith("www."):
        value = "https://" + value

    elif re.match(
        r"^(?:[a-z0-9-]+\.)+[a-z]{2,63}(?:[/?#]|$)",
        value,
        flags=re.IGNORECASE,
    ):
        value = "https://" + value

    return value

def _network_href(href: str) -> str | None:
    """Return the inspectable HTTP(S) form of a link, or None.

    ``None`` means the value is not a network destination (fragment, relative
    path, mailto:, tel:, ...), so it must not be treated as a suspicious link.
    """
    value = _normalize_visible_link((href or "").strip())
    if not value:
        return None
    if value.startswith("#"):
        return None
    # Protocol-relative links (//host/path) do have a network destination.
    if value.startswith("//"):
        return "https:" + value
    try:
        scheme = urlparse(value).scheme.lower()
    except ValueError:
        return None
    return value if scheme in {"http", "https"} else None


def _validate_hostname(hostname: str) -> tuple[bool, bool]:
    """Validate a hostname and identify internationalized domain names."""
    if not hostname:
        return False, False

    try:
        ipaddress.ip_address(hostname)
        return True, False
    except ValueError:
        pass

    hostname = hostname.rstrip(".")

    if not hostname or len(hostname) > 253:
        return False, False

    labels = hostname.split(".")
    is_internationalized = False

    for label in labels:
        if not label or len(label) > 63:
            return False, is_internationalized

        if label.startswith("-") or label.endswith("-"):
            return False, is_internationalized

        if not re.fullmatch(r"[A-Za-z0-9-]+", label):
            is_internationalized = True

        if label.lower().startswith("xn--"):
            is_internationalized = True

        try:
            idna.encode(label, uts46=True, std3_rules=True)
        except idna.IDNAError:
            return False, is_internationalized

    return True, is_internationalized


def _scheme_of(href: str) -> str | None:
    try:
        return (urlparse(href).scheme or "").lower() or None
    except ValueError:
        return None


# Conservative brand heuristics; not proof of malicious intent.
_BRANDS = {"google": ("google.com",), "microsoft": ("microsoft.com", "microsoftonline.com"),
           "paypal": ("paypal.com",), "apple": ("apple.com",), "amazon": ("amazon.com", "amazonaws.com"),
           "office365": ("office365.com", "office.com"), "linkedin": ("linkedin.com",)}
_CONFUSABLES = str.maketrans({"а":"a", "е":"e", "о":"o", "р":"p", "с":"c", "х":"x", "і":"i", "у":"y", "ӏ":"l", "0":"o", "1":"l", "5":"s"})

def _under(host, domain):
    return host == domain or host.endswith("." + domain)

def _sensitive_url(p):
    return bool(p.query or p.username is not None or p.password is not None or re.search(
        r"(?:^|/)(?:token|secret|invite|reset|external|prospect|request|session|auth)(?:[/_-]|$)|(?:^|/)[A-Za-z0-9_-]{24,}(?:/|$)", p.path, re.I))

def _advanced_findings(p, host):
    out = []
    def add(code, message):
        out.append(_finding(code, message))
    if p.scheme == "http":
        add("INSECURE_HTTP_URL", "URL uses unencrypted HTTP.")
    if p.port is not None and p.port != (443 if p.scheme == "https" else 80):
        add("NONSTANDARD_URL_PORT", "URL uses a nonstandard network port.")
    try:
        unicode_host = idna.decode(host)
    except (idna.IDNAError, UnicodeError):
        unicode_host = host
    scripts = {script for c in unicode_host for script in ("LATIN", "CYRILLIC", "GREEK") if script in unicodedata.name(c, "")}
    if len(scripts) > 1:
        add("MIXED_SCRIPT_DOMAIN", "Hostname mixes potentially confusable writing systems.")
    for brand, domains in _BRANDS.items():
        if any(_under(host, d) for d in domains):
            continue
        labels = unicode_host.split(".")[:-1]
        if any(d in host for d in domains):
            add("DECEPTIVE_SUBDOMAIN", "Hostname embeds a protected brand domain outside its legitimate suffix.")
        elif any(x != brand and x.translate(_CONFUSABLES) == brand for x in labels) or any(x == brand for x in labels):
            add("LOOKALIKE_DOMAIN", "Hostname resembles a protected brand outside its known domains.")
    raw = p.path + "?" + p.query
    decoded = unquote(raw)
    if unquote(decoded) != decoded:
        add("DOUBLE_ENCODED_URL", "URL contains multiple percent-encoding layers.")
    if re.search(r"\.(?:zip|rar|7z|img|vhd|gz)(?:$|/)", unquote(p.path), re.I):
        add("SUSPICIOUS_ARCHIVE_DOWNLOAD", "URL suggests an archive or disk image download.")
    if re.search(r"/(?:login|verify|password|credential)[_-](?:urgent|unlock|restore|update)(?:/|$)", decoded, re.I):
        add("SUSPICIOUS_URL_PATH", "URL path combines credential and urgency indicators.")
    if _sensitive_url(p) and (re.search(r"(?:token|secret|password|session|external|prospect|request|invite|reset)", raw, re.I) or p.username is not None):
        add("SENSITIVE_URL_TOKEN", "URL may contain private access identifiers; review sharing permissions.")
    for k, v in parse_qsl(p.query, max_num_fields=200) if p.query.count("&") < 200 else []:
        if k.lower() not in {"url", "redirect", "redirect_uri", "next", "target", "dest", "destination", "continue", "return_to"}:
            continue
        if unquote(v).lower().startswith(("https://", "http://", "//")):
            add("NESTED_REDIRECT_URL", "URL contains a nested network destination; final destination is not verified.")
        elif 12 <= len(v) <= 4096:
            try:
                decoded_value = base64.b64decode(v + "=" * (-len(v) % 4), altchars=b"-_", validate=True).decode("utf-8")
                if decoded_value.lower().startswith(("https://", "http://")):
                    add("ENCODED_URL_DESTINATION", "Redirect parameter contains an encoded network destination.")
            except (ValueError, UnicodeError):
                pass
    return out

# Outbound policy: defanged links with a matching sensitive-action hostname
# and path are blocked for review. This is not a live malware determination.
_HIGH_RISK_DEFANGED_PATTERNS = (
    ("CREDENTIAL_CAPTURE_URL", r"bank[- ]check|login[- ]security|mail[- ]recovery", r"verify|credential[- ]capture|secure[- ]login"),
    ("SUSPICIOUS_REMOTE_ACCESS_URL", r"remote[- ](?:support|access)", r"connect|session|control"),
    ("FRAUDULENT_PAYMENT_URL", r"payment[- ](?:instruction|change|redirect)", r"transfer|redirect|update"),
    ("SENSITIVE_DATA_EXFILTRATION_URL", r"external[- ]drop|data[- ]transfer", r"payroll[- ]upload|customer[- ]export|employee[- ]export"),
    ("GIFTCARD_FRAUD_URL", r"gift[- ]?card[- ]request", r"redeem|claim"),
    ("SUSPICIOUS_FILE_DOWNLOAD", r"unknown[- ]tool|file[- ]restore", r"cleanup[- ]download|run[- ]installer"),
)
FINDING_SEVERITIES.update({code: "HIGH" for code, _, _ in _HIGH_RISK_DEFANGED_PATTERNS})


def _defanged_action_findings(parsed, host, obfuscated):
    if not obfuscated:
        return []
    # Only inspect explicit host labels and path segments, not arbitrary
    # query strings or email prose. Require both indicators on the same URL.
    labels = host.split(".")
    segments = [part.lower() for part in _decoded(parsed.path).split("/") if part]
    out = []
    for code, host_pattern, path_pattern in _HIGH_RISK_DEFANGED_PATTERNS:
        if any(re.fullmatch(host_pattern, label, re.I) for label in labels) and any(
            re.fullmatch(path_pattern, segment, re.I) for segment in segments
        ):
            item = _finding(code, "Defanged URL combines a sensitive-action hostname and matching path; blocked by outbound URL policy.", confirmed=True)
            item["policy_confirmed"] = True
            item["destination_verified"] = False
            out.append(item)
    return out


def _inspect_single_url_impl(
    href: str,
    display_text: str = "",
) -> list[dict]:
    """Inspect one URL and return any security findings.

    Non-network links that are legitimate in email (mailto:, tel:, cid:,
    fragments and relative paths) yield no findings.
    """
    findings: list[dict] = []

    href = (href or "").strip()
    if not href:
        return findings

    # In-page anchors and relative links have no network destination.
    if href.startswith("#"):
        return findings

    if len(href) > _MAX_URL_LENGTH:
        return [_finding("EXCESSIVE_URL_LENGTH", "URL exceeds the inspection length limit.")]

    # Detect obfuscation before normalization.
    original_href = href

    if (
        re.match(r"^hxxps?(?::|\[:\])//", original_href, re.I)
        or "[.]" in original_href
        or "[:]" in original_href
    ):
        findings.append(_finding(
            "OBFUSCATED_URL",
            "An obfuscated or defanged URL was detected. "
            "Review the destination before sending.",
            confirmed=False,
        ))

    href = _normalize_visible_link(original_href)
    if href.startswith("//"):
        href = "https:" + href
    if re.search(r"[\x00-\x20\x7f\\]", href) or any(unicodedata.category(c) == "Cf" for c in href):
        findings.append(_finding("AMBIGUOUS_URL", "URL contains whitespace, control characters or backslashes."))
    compact = re.sub(r"[\x00-\x20]", "", href)
    if _scheme_of(compact) in DANGEROUS_SCHEMES:
        return findings + [_finding("DANGEROUS_URL_SCHEME", "Executable or active-content URL scheme.", confirmed=True)]
    try:
        urlparse(href)
    except ValueError:
        return [_finding("MALFORMED_URL", "A URL contains an invalid host or port.")]
    scheme = _scheme_of(href)

    if scheme in BENIGN_SCHEMES:
        return findings

    if scheme in DANGEROUS_SCHEMES:
        findings.append(_finding(
            "DANGEROUS_URL_SCHEME",
            "A hyperlink uses a scheme that can execute or inline active content.",
            confirmed=True,
        ))
        return findings

    if scheme is None:
        # Relative link: "/unsubscribe", "images/logo.png", "?page=2".
        # Protocol-relative "//host/path" is a real network destination.
        if href.startswith("//"):
            href = "https:" + href
        else:
            return findings

    elif scheme not in {"http", "https"}:
        # FTP, news, custom application schemes, etc.
        return [_finding(
            "NON_HTTP_LINK",
            "A hyperlink uses a non-HTTP(S) scheme.",
        )]

    parsed = urlparse(href)

    try:
        hostname = parsed.hostname
        parsed.port  # Accessing this validates the port.
    except ValueError:
        return [_finding("MALFORMED_URL", "A URL contains an invalid host or port.")]

    if not hostname or not parsed.netloc:
        return [_finding(
            "MALFORMED_URL",
            "An HTTP(S) hyperlink has a missing or invalid hostname.",
        )]

    host = hostname.lower().rstrip(".")
    findings.extend(_advanced_findings(parsed, host))
    findings.extend(_defanged_action_findings(
        parsed, host, any(f["code"] == "OBFUSCATED_URL" for f in findings)
    ))
    if host.rsplit(".", 1)[-1] in {"invalid", "example", "test"}:
        findings.append(_finding("RESERVED_INVALID_DOMAIN", "Reserved invalid public destination.", confirmed=True))
    elif host.rsplit(".", 1)[-1] in {"localhost", "local", "onion", "internal"} or "." not in host and ":" not in host:
        findings.append(_finding("NONPUBLIC_HOSTNAME", "Non-public hostname requires review."))
    if any(host == d or host.endswith("." + d) for d in ("example.com", "example.net", "example.org")):
        findings.append(_finding("RESERVED_EXAMPLE_DOMAIN", "URL uses a documentation-only example domain."))
    if re.search(r"\.(?:exe|msi|scr|bat|cmd|ps1|vbs|js|hta|apk|lnk|iso|dll)(?:$|/)", unquote(parsed.path), re.I):
        findings.append(_finding("SUSPICIOUS_DOWNLOAD", "URL path suggests an executable or potentially risky download."))
    if re.search(r"(?:^|&)(?:url|redirect|redirect_uri|next|target|dest|destination|continue|return_to)=https?://", unquote(parsed.query), re.I):
        findings.append(_finding("REDIRECT_PARAMETER", "URL contains an external redirect destination."))
    if re.fullmatch(r"(?:0x[0-9a-f]+|[0-9]+)(?:\.(?:0x[0-9a-f]+|[0-9]+)){0,3}", host, re.I):
        try:
            ipaddress.ip_address(host)
        except ValueError:
            findings.append(_finding("AMBIGUOUS_URL", "URL uses a nonstandard numeric hostname."))

    # Warn if an account-login/credential page is linked using plain HTTP.
    # This signal alone does not prove phishing or malware.
    if scheme == "http" and re.search(
        r"(?:login|sign[-_]?in|passw(?:or)?d|credential|reset|verify)",
        parsed.path + "?" + parsed.query,
        flags=re.IGNORECASE,
    ):
        findings.append(_finding(
            "INSECURE_LOGIN_URL",
            "A login or verification link uses unencrypted HTTP; review before sending.",
        ))

    if parsed.username is not None or parsed.password is not None:
        findings.append(_finding(
            "URL_CREDENTIALS_PRESENT",
            "A URL contains embedded user information before its host.",
        ))

    try:
        ipaddress.ip_address(hostname)
        is_ip_address = True
        if any(ipaddress.ip_address(hostname) in ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")):
            findings.append(_finding("DOCUMENTATION_IP", "Documentation IP is not a public destination.", confirmed=True))
        if not ipaddress.ip_address(hostname).is_global:
            findings.append(_finding("NONPUBLIC_IP", "URL points to a non-public or special-use IP address."))
    except ValueError:
        is_ip_address = False

    if is_ip_address:
        findings.append(_finding(
            "IP_ADDRESS_LINK",
            "A hyperlink uses an IP address as its host.",
        ))
    else:
        valid_hostname, is_internationalized = _validate_hostname(hostname)

        if not valid_hostname:
            findings.append(_finding(
                "INVALID_HOSTNAME",
                "A hyperlink contains a malformed hostname.", confirmed=True,
            ))

        if is_internationalized:
            findings.append(_finding(
                "IDN_HOSTNAME",
                "A hyperlink uses Unicode or Punycode hostname characters. "
                "Review the domain carefully.",
            ))

    # Compare the displayed URL with the actual destination.
    if display_text:
        displayed = _normalize_visible_link(display_text.strip())
        if displayed.lower().startswith(("http://", "https://")):
            try:
                shown = urlsplit(displayed)
                actual = urlsplit(href)
                shown_host = (shown.hostname or "").lower().rstrip(".")
                actual_host = (actual.hostname or "").lower().rstrip(".")
                if shown_host != actual_host or (shown.scheme == "https" and actual.scheme == "http"):
                    findings.append(_finding(
                        "LINK_TEXT_MISMATCH",
                        "The displayed URL host or security scheme differs from the hyperlink target.",
                    ))
            except ValueError:
                findings.append(_finding("MALFORMED_URL", "A displayed URL is malformed."))

    return findings



def _inspect_single_url(href, display_text=""):
    result = _inspect_single_url_impl(href, display_text)
    result.extend(_additional_checks(href))
    evidence = hashlib.sha256(href.encode("utf-8", errors="replace")).hexdigest()[:24]
    for item in result:
        item["url_id"] = evidence
    return result


def _extra_markup_urls(soup):
    for tag in soup.find_all(True):
        for value in (tag.get("style", ""), tag.get_text() if tag.name == "style" else ""):
            for m in re.finditer(r"url\(\s*['\"]?([^)'\"]+)['\"]?\s*\)", str(value), re.I):
                yield m.group(1).strip()
        for part in str(tag.get("srcset", "")).split(","):
            fields = part.strip().split()
            if fields:
                yield fields[0]

def _document_candidates(soup: BeautifulSoup) -> list[str]:
    """Return unique, structurally inspectable network URLs in the document."""
    candidates: list[str] = []
    seen: set[str] = set()

    def add(value: str) -> None:
        if value and value not in seen and len(candidates) <= _MAX_URLS:
            seen.add(value)
            candidates.append(value)

    for link in soup.find_all("a", href=True, limit=_MAX_URLS + 1):
        network = _network_href((link.get("href") or "").strip())
        if network:
            add(network)

    for tag in soup.find_all(True):
        for attr in ("src", "action", "formaction", "poster", "background", "data", "href", "xlink:href"):
            value = tag.get(attr)
            if isinstance(value, str):
                add(_network_href(value))
        if tag.name == "meta" and str(tag.get("http-equiv", "")).lower() == "refresh":
            match = re.search(r"url\s*=\s*(.+)", str(tag.get("content", "")), re.I)
            if match:
                add(_network_href(match.group(1).strip(" \"'")))
    for match in URL_PATTERN.finditer(soup.get_text(" ", strip=True)):
        network = _network_href(
            _normalize_visible_link(match.group(0).rstrip(TRAILING_PUNCTUATION))
        )
        if network:
            add(network)

    for value in _extra_markup_urls(soup):
        add(_network_href(value))
    return candidates


def _dedupe(findings: list[dict]) -> list[dict]:
    unique: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for item in findings:
        key = (str(item.get("code", "")), str(item.get("message", "")), str(item.get("url_id", "")))
        if key in seen:
            continue
        seen.add(key)
        unique.append(item)
    return unique


def _inspect_document(soup: BeautifulSoup) -> list[dict]:
    findings: list[dict] = []
    inspected: set[str] = set()
    def capped():
        if len(inspected) >= _MAX_URLS:
            findings.append(_finding("URL_LIMIT_EXCEEDED", "Structural inspection limit reached."))
            return True
        return False

    # 1. Inspect HTML hyperlinks, including non-HTTP(S) schemes.
    for link in soup.find_all("a", href=True, limit=_MAX_URLS + 1):
        href = (link.get("href") or "").strip()
        if not href:
            continue
        if capped():
            return _dedupe(findings)
        inspected.add(href)
        findings.extend(_inspect_single_url(href, link.get_text(" ", strip=True)))

    for tag in soup.find_all(True):
        for attr in ("src", "action", "formaction", "poster", "background", "data", "href", "xlink:href"):
            value = tag.get(attr)
            if isinstance(value, str) and value not in inspected:
                if capped():
                    return _dedupe(findings)
                inspected.add(value)
                findings.extend(_inspect_single_url(value))
        if tag.name == "meta" and str(tag.get("http-equiv", "")).lower() == "refresh":
            match = re.search(r"url\s*=\s*(.+)", str(tag.get("content", "")), re.I)
            if match:
                findings.extend(_inspect_single_url(match.group(1).strip(" \"'")))
    # 2. Inspect URLs written directly in the email's visible text.
    visible_text = soup.get_text(" ", strip=True)

    for match in URL_PATTERN.finditer(visible_text):
        href = match.group(0).rstrip(TRAILING_PUNCTUATION)

        if not href or href in inspected:
            continue

        if capped():
            return _dedupe(findings)
        inspected.add(href)
        findings.extend(_inspect_single_url(href))

    for value in _extra_markup_urls(soup):
        if value not in inspected:
            if capped():
                return _dedupe(findings)
            inspected.add(value)
            findings.extend(_inspect_single_url(value))
    for m in re.finditer(r"\[([^\]\n]{1,2048})\]\((https?://[^\s)]+)\)", visible_text, re.I):
        if capped(): break
        inspected.add(m.group(2))
        findings.extend(_inspect_single_url(m.group(2), m.group(1)))
    return _dedupe(findings)


def inspect_urls(html: str) -> list[dict]:
    """
    Inspect hyperlinks and plain-text HTTP/HTTPS URLs in an email body.

    Includes local threat intelligence checks; no live destination access.
    """
    soup = _parse_document((html or "")[:_MAX_BODY])
    findings = _inspect_document(soup)
    if len(html or "") > _MAX_BODY:
        findings.append(_finding("URL_LIMIT_EXCEEDED", "Input truncated."))
    candidates, limited = _expand_destinations(_document_candidates(soup))
    _inspect_reputation(candidates, findings)
    if limited:
        findings.append(_finding("URL_LIMIT_EXCEEDED", "Nested URL inspection limit exceeded."))
    return _dedupe(findings)


SHORTENER_HOSTS = frozenset({"bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "ow.ly"})


def _trusted_domains() -> set[str]:
    return {
        x.strip().lower().rstrip(".")
        for x in os.getenv("OMG_TRUSTED_LINK_DOMAINS", "").split(",")
        if x.strip()
    }


# Local, administrator-managed threat snapshots. No external requests.
from pathlib import Path
from urllib.parse import urlunsplit
_TEST_HOST = "testsafebrowsing.appspot.com"
_TEST_PATHS = {"/s/unwanted.html", "/s/malware.html", "/s/phishing.html"}
_LOCAL_LOCK = threading.Lock()
_LOCAL_CACHE = {}
_FEEDS = ("malicious_urls.txt", "phishing_urls.txt", "malicious_domains.txt", "custom_blocklist.txt", "adult_domains.txt", "gambling_domains.txt")

def _host_key(host):
    return idna.encode(host.rstrip("."), uts46=True).decode().lower()

def _url_key(value):
    p = urlsplit(_network_href(value) or "")
    if not p.hostname or p.username is not None or p.password is not None:
        raise ValueError("Invalid reputation URL")
    host = p.hostname.rstrip(".").lower()
    try:
        ip = ipaddress.ip_address(host)
        host = "[" + str(ip) + "]" if ip.version == 6 else str(ip)
    except ValueError:
        host = _host_key(host)
    port = p.port
    if port is not None and port != (443 if p.scheme == "https" else 80):
        host += ":" + str(port)
    return urlunsplit((p.scheme.lower(), host, p.path or "/", p.query, ""))


def _local_snapshot():
    root = Path(
        os.getenv(
            "OMG_URL_THREAT_DIR",
            str(Path(__file__).resolve().parent / "data")
        )
    )

    try:
        max_age = max(
            60,
            int(os.getenv(
                "OMG_URL_THREAT_MAX_AGE_SECONDS", "86400"
            ))
        )
    except ValueError:
        max_age = 86400

    _LOG.debug(
        "OMG THREAT CONFIG: directory=%s | "
        "max_age_seconds=%s | max_age_hours=%.2f",
        root,
        max_age,
        max_age / 3600
    )

    urls, domains = set(), set()
    fresh = True

    for name in _FEEDS:
        path = root / name

        try:
            stat = path.stat()

            if stat.st_size > 64 * 1024 * 1024:
                raise ValueError("Feed too large")

            stamp = (
                stat.st_mtime_ns,
                stat.st_size,
                stat.st_ino
            )

            with _LOCAL_LOCK:
                cached = _LOCAL_CACHE.get(str(path))

                if cached is None or cached[0] != stamp:
                    u, d = set(), set()

                    with path.open(encoding="utf-8-sig") as stream:
                        rejected = accepted = 0
                        for line_number, line in enumerate(stream, 1):
                            value = line.strip()
                            if not value or value.startswith(("#", "!")):
                                continue
                            try:
                                if len(value) > _MAX_URL_LENGTH:
                                    raise ValueError("Oversized feed entry")
                                if value.lower().startswith(("http://", "https://")):
                                    u.add(_url_key(value))
                                elif name == "malicious_urls.txt" and value.startswith("host:"):
                                    host = value[5:]
                                    try:
                                        d.add(str(ipaddress.ip_address(host)))
                                    except ValueError:
                                        d.add(_host_key(host))
                                elif name == "malicious_urls.txt" and value.startswith("url-noscheme:"):
                                    for scheme in ("http://", "https://"):
                                        u.add(_url_key(scheme + value[13:]))
                                elif name not in {"malicious_urls.txt", "phishing_urls.txt"}:
                                    d.add(_host_key(value))
                                else:
                                    raise ValueError("Expected full URL")
                                accepted += 1
                            except (ValueError, UnicodeError, idna.IDNAError) as exc:
                                rejected += 1
                                if rejected <= 5:
                                    _LOG.warning("Invalid feed entry: %s | Line: %d | Reason: %s", name, line_number, type(exc).__name__)
                        if rejected:
                            _LOG.warning("Feed %s: accepted=%d rejected=%d", name, accepted, rejected)
                        if rejected and (not accepted or rejected / (accepted + rejected) > 0.05):
                            raise ValueError("Excessive invalid feed entries")

                    cached = (
                        stamp,
                        frozenset(u),
                        frozenset(d)
                    )

                    if len(_LOCAL_CACHE) >= 24:
                        _LOCAL_CACHE.clear()

                    _LOCAL_CACHE[str(path)] = cached

            urls.update(cached[1])
            domains.update(cached[2])

            if name in _FEEDS[:3]:
                age_seconds = time.time() - stat.st_mtime

                if age_seconds > max_age:
                    fresh = False

                    _LOG.warning(
                        "URL threat feed stale: %s | Age: %.2f hours",
                        name,
                        age_seconds / 3600
                    )

                elif not (cached[1] or cached[2]):
                    fresh = False

                    _LOG.warning(
                        "URL threat feed empty: %s",
                        name
                    )

        except (OSError, ValueError, UnicodeError, idna.IDNAError) as exc:

            if name in _FEEDS[:3] or path.exists():
                fresh = False

                _LOG.warning(
                    "URL threat feed unavailable: %s | Reason: %s",
                    name,
                    type(exc).__name__
                )

            # Retain previously loaded threat intelligence.
            with _LOCAL_LOCK:
                cached = _LOCAL_CACHE.get(str(path))

            if cached:
                urls.update(cached[1])
                domains.update(cached[2])

    return urls, domains, fresh


def _inspect_reputation(candidates, findings):
    if not candidates: return "not_applicable"
    urls, domains, fresh = _local_snapshot()
    for url in candidates:
        try:
            p = urlsplit(url)
            host = (p.hostname or "").lower().rstrip(".")
            test = host == _TEST_HOST and _decoded(p.path) in _TEST_PATHS
            matched = test or _url_key(url) in urls
            if not matched:
                try: host = _host_key(host)
                except (ValueError, idna.IDNAError): continue
                try:
                    ipaddress.ip_address(host)
                    matched = host in domains
                except ValueError:
                    labels = host.split(".")
                    matched = any(".".join(labels[i:]) in domains for i in range(len(labels)))
            if matched:
                item = _finding("KNOWN_MALICIOUS_URL", "Recognized browser security test endpoint (simulated threat)." if test else "Destination matches administrator-approved local threat or policy blocklist.", confirmed=True)
                item["url_id"] = hashlib.sha256(url.encode("utf-8", errors="replace")).hexdigest()[:24]
                findings.append(item)
        except (ValueError, UnicodeError, idna.IDNAError):
            continue
    if not fresh:
        findings.append(_finding("URL_REPUTATION_UNVERIFIED", "Local threat intelligence is missing, empty, invalid or stale; review unmatched destinations."))
        return "required_unavailable"
    return "complete"


def validate_urls(body: str = "", html: str = "", extra_urls: list[str] | None = None) -> dict:
    """Bounded structural inspection and optional privacy-aware reputation lookup."""
    combined = "\n\n".join(x for x in (body, html) if x)
    truncated = len(combined) > _MAX_BODY
    soup = _parse_document(combined[:_MAX_BODY])

    findings = _inspect_document(soup)
    candidates = _document_candidates(soup)
    if truncated:
        findings.append(_finding("URL_LIMIT_EXCEEDED", "Email exceeded the URL inspection input limit."))

    # Explicit URL field(s) are inspected even when not written in the body.
    # Include non-http schemes in the detector rather than silently ignoring them.
    listed_urls = [
    x.strip()
    for x in (extra_urls or [])[:_MAX_URLS]
    if x and x.strip()
    ]
    seen_candidates = set(candidates)
    for value in listed_urls:
        findings.extend(_inspect_single_url(value))
        network = _network_href(value)
        if not network and not _scheme_of(value) and not value.startswith(("#", "/", "?")):
            findings.append(_finding("MALFORMED_URL", "Explicit URL has no recognized network destination."))

        if network and network not in seen_candidates:
            seen_candidates.add(network)
            candidates.append(network)

    # Distinct static warning heuristic; does NOT assert the target is malicious.
    seen_hosts = set()
    for value in candidates:
        try:
            host = (urlsplit(value).hostname or "").lower().rstrip(".")
        except ValueError:
            continue
        if host in SHORTENER_HOSTS and host not in seen_hosts:
            seen_hosts.add(host)
            findings.append(_finding(
                "SHORTENED_URL",
                "A URL shortener obscures its destination; review the redirect before sending.",
            ))

    # Context matters: a structurally normal HTTPS URL may still ask users to
    # change financial details or verify an account. This is review-only; no
    # live reputation or sender-identity verification is performed here.
    # Configure OMG_TRUSTED_LINK_DOMAINS with explicit, verified domains.
    trusted = _trusted_domains()

    def allowlisted(host: str) -> bool:
        return host in trusted

    untrusted_urls = []
    for value in sorted(set(candidates)):
        try:
            parsed = urlsplit(value)
            hostname = (parsed.hostname or "").lower().rstrip(".")
            if hostname and not allowlisted(hostname):
                untrusted_urls.append(value)
        except ValueError:
            continue
    if untrusted_urls:
        visible = soup.get_text(" ", strip=True)
        visible = re.sub(r"\s+", " ", visible)[:100_000]
        # Match specific requests, not unrelated words across sentences.
        account_topic = True
        account_update = re.search(
            r"\b(?:verify|validate|confirm|update|revalidate|reactivate|restore|secure)\s+"
            r"(?:(?:your|the|existing|current)\s+)?"
            r"(?:online\s+|user\s+|bank\s+)?"
            r"(?:account(?!\s+management\b)|identity|login credentials|password|profile details)\b"
            r"|\b(?:your account|your profile)\s+(?:is|has been|will be)\s+"
            r"(?:suspended|locked|disabled|expired|deactivated|restricted)\b",
            visible, re.I,
        )
        payment_topic = True
        payment_change = re.search(
            r"\b(?:revised|updated|changed|new|change|update|replace|modify)\s+"
            r"(?:(?:your|our|the|existing)\s+)?"
            r"(?:bank account|banking details|bank details|payment instructions|"
            r"payment details|beneficiary details|remittance instructions)\b"
            r"|\b(?:bank details|payment instructions|beneficiary details)\s+"
            r"(?:have been|has been|were|are)\s+(?:changed|updated|revised|replaced)\b",
            visible, re.I,
        )
        if account_topic and account_update:
            findings.append(_finding(
                "ACCOUNT_UPDATE_LINK_REVIEW",
                "Account-update request includes a URL whose destination and authorization have not been independently verified.",
            ))
        if payment_topic and payment_change:
            findings.append(_finding(
                "PAYMENT_UPDATE_LINK_REVIEW",
                "Changed payment instructions include a non-allowlisted URL; independently confirm bank details.",
            ))

    limited = truncated or any(f["code"] == "URL_LIMIT_EXCEEDED" for f in findings) or len(candidates) > _MAX_URLS or len(extra_urls or []) > _MAX_URLS
    if limited:
        findings.append(_finding("URL_LIMIT_EXCEEDED", "URL inspection limits exceeded; coverage is incomplete."))
    candidates, nested_limited = _expand_destinations(candidates)
    limited = limited or nested_limited
    if nested_limited:
        findings.append(_finding("URL_LIMIT_EXCEEDED", "Nested URL inspection limit exceeded."))
    for value in candidates:
        findings.extend(_inspect_single_url(value))
    reputation_coverage = _inspect_reputation(candidates[:_MAX_URLS], findings)
    from .dns_validator import inspect_dns
    dns_findings, dns_coverage = inspect_dns(candidates)
    findings.extend(dns_findings)
    if limited and reputation_coverage == "complete":
        reputation_coverage = "review_required"

    # Findings already carry severity for the downstream scoring engine.
    # Do not penalize URL presence or double-count findings here.
    return {
        "findings": _dedupe(findings),
        "url_count": len(candidates) + len({f.get("url_id") for f in findings if f["code"] == "DANGEROUS_URL_SCHEME" and f.get("url_id")}),
        "context_penalty": 0.0,
        "coverage": {
            "url_syntax_inspection": "partial" if limited else "complete",
            "url_destination_inspection": dns_coverage,
            "url_reputation": reputation_coverage,
        },
    }


# Additional bounded, offline security checks. No target connections are made.
from html import unescape

FINDING_SEVERITIES.update({
    "TYPOSQUATTING_DOMAIN": "HIGH", "BRAND_KEYWORD_IMPERSONATION": "HIGH",
    "ENCODED_HOSTNAME": "HIGH", "BIDI_CONTROL_CHARACTER": "HIGH",
    "DOUBLE_EXTENSION_DOWNLOAD": "HIGH", "MACRO_DOCUMENT_DOWNLOAD": "MEDIUM",
    "SECRET_IN_URL": "HIGH", "JWT_TOKEN_IN_URL": "HIGH", "PII_IN_URL": "HIGH",
    "FRAGMENT_DESTINATION": "MEDIUM", "HTTPS_DOWNGRADE_REDIRECT": "HIGH",
    "PRIVATE_NESTED_DESTINATION": "HIGH", "ACTIVE_CONTENT_REVIEW": "HIGH",
    "SUSPICIOUS_SUBDOMAIN_DEPTH": "MEDIUM", "MARKDOWN_LINK_MISMATCH": "HIGH",
})
_BRANDS.update({"github": ("github.com",), "dropbox": ("dropbox.com",),
    "docusign": ("docusign.com", "docusign.net"), "adobe": ("adobe.com",),
    "zoom": ("zoom.us", "zoom.com"), "salesforce": ("salesforce.com",),
    "okta": ("okta.com",), "fedex": ("fedex.com",), "dhl": ("dhl.com",),
    "netflix": ("netflix.com",), "whatsapp": ("whatsapp.com",),
    "facebook": ("facebook.com", "fb.com"), "sbi": ("sbi.co.in", "onlinesbi.sbi")})
SHORTENER_HOSTS = SHORTENER_HOSTS | {"rebrand.ly", "shorturl.at", "rb.gy", "buff.ly", "lnkd.in", "goo.gl", "t.ly", "tiny.cc"}

def _one_edit(a, b):
    if a == b or abs(len(a)-len(b)) > 1:
        return False
    if len(a) == len(b):
        diff = [i for i,(x,y) in enumerate(zip(a,b)) if x != y]
        return len(diff)==1 or (len(diff)==2 and diff[1]==diff[0]+1 and a[diff[0]]==b[diff[1]] and a[diff[1]]==b[diff[0]])
    if len(a)>len(b): a,b=b,a
    return any(b[:i]+b[i+1:]==a for i in range(len(b)))

def _decoded(value):
    for _ in range(3):
        new = unescape(unquote(value))
        if new == value: break
        value = new
    return value

def _nested(url):
    try: p = urlsplit(url)
    except ValueError: return
    for part in (p.query, p.fragment):
        for field in part.split("&")[:100]:
            v = _decoded(field.partition("=")[2] if "=" in field else field)
            if len(v)>_MAX_URL_LENGTH: continue
            if re.fullmatch(r"[A-Za-z0-9_+/=-]{12,4096}", v):
                try: v = base64.b64decode(v+"="*(-len(v)%4), altchars=b"-_", validate=True).decode()
                except (ValueError, UnicodeError): pass
            if v.startswith("//"): v="https:"+v
            if v.lower().startswith(("http://", "https://")): yield v

def _expand_destinations(candidates):
    out=list(dict.fromkeys(candidates))[:_MAX_URLS]; seen=set(out); limited=len(candidates)>_MAX_URLS
    queue=[(v,0) for v in out]
    for url, depth in queue:
        for child in _nested(url):
            if child in seen: continue
            if depth>=3 or len(out)>=_MAX_URLS:
                limited=True; continue
            seen.add(child); out.append(child); queue.append((child,depth+1))
    return out, limited

def _additional_checks(href):
    out=[]
    def add(code, message): out.append(_finding(code,message))
    if len(href)>_MAX_URL_LENGTH: return out
    if any(unicodedata.bidirectional(c) in {"RLO","LRO","RLE","LRE","PDF","RLI","LRI","FSI","PDI"} for c in href):
        add("BIDI_CONTROL_CHARACTER", "URL contains bidirectional control characters.")
    if href.lower().startswith(("data:","blob:","about:")):
        if not re.match(r"data:image/(?:png|jpeg|gif|webp);base64,",href,re.I) and href.lower()!="about:blank":
            add("ACTIVE_CONTENT_REVIEW", "Inline or browser-local content requires review.")
        return out
    try: p=urlsplit(_normalize_visible_link(href)); host=(p.hostname or "").lower().rstrip(".")
    except ValueError: return out
    if not host: return out
    if "%" in host: add("ENCODED_HOSTNAME", "Hostname contains percent encoding.")
    if len(host.split("."))>6: add("SUSPICIOUS_SUBDOMAIN_DEPTH", "Hostname has unusually many labels.")
    try: labels=idna.decode(host).lower().split(".")[:-1]
    except (ValueError, UnicodeError, idna.IDNAError): labels=host.split(".")[:-1]
    for brand, domains in _BRANDS.items():
        if any(_under(host,d) for d in domains): continue
        if len(brand)>=5 and any(_one_edit(label,brand) for label in labels):
            add("TYPOSQUATTING_DOMAIN", "Hostname differs from a protected brand by a small edit.")
        if any(brand in label.split("-") and label!=brand for label in labels):
            add("BRAND_KEYWORD_IMPERSONATION", "Hostname combines a protected brand with other keywords.")
    path=_decoded(p.path)
    if re.search(r"\.(?:pdf|docx?|xlsx?|jpg|png|txt)\.(?:exe|scr|js|bat|cmd|lnk|msi|ps1)$",path,re.I):
        add("DOUBLE_EXTENSION_DOWNLOAD", "Download path has a document and executable extension.")
    if re.search(r"\.(?:docm|xlsm|pptm|xlam|dotm)$",path,re.I): add("MACRO_DOCUMENT_DOWNLOAD", "URL suggests a macro-enabled document.")
    for field in (p.query+"&"+p.fragment).split("&")[:200]:
        k,_,v=field.partition("="); k=_decoded(k).lower(); v=_decoded(v)
        if v and k in {"password","passwd","api_key","apikey","client_secret","access_token","refresh_token","session_token"}: add("SECRET_IN_URL", "URL contains a named credential or secret parameter.")
        if re.fullmatch(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+",v): add("JWT_TOKEN_IN_URL", "URL contains a JWT-like token.")
        if v and k in {"ssn","aadhaar","passport_number","credit_card","card_number"}: add("PII_IN_URL", "URL contains a potentially sensitive personal-data parameter.")
    for child in _nested(href):
        try:
            q=urlsplit(child)
            if p.scheme=="https" and q.scheme=="http": add("HTTPS_DOWNGRADE_REDIRECT", "Embedded destination uses HTTP; actual redirect not verified.")
            if q.hostname and not ipaddress.ip_address(q.hostname).is_global: add("PRIVATE_NESTED_DESTINATION", "Embedded destination contains a non-public IP.")
        except ValueError: pass
    if p.fragment and re.search(r"https?://",_decoded(p.fragment),re.I): add("FRAGMENT_DESTINATION", "URL fragment contains a network destination.")
    return out