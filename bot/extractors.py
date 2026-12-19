"""SSRF validation, keyword/regex matching, numeric value extraction, and RSS/Atom parsing."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import socket
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from typing import Any, Callable
from urllib.parse import urlparse


class SSRFError(ValueError):
    """Raised when a URL points to a blocked scheme, hostname, or non-public IP."""


class ExtractionError(ValueError):
    """Raised when a numeric value or feed cannot be extracted from response content."""


@dataclass(frozen=True, slots=True)
class FeedEntry:
    key: str
    title: str
    link: str
    published: str = ""


_BLOCKED_HOSTNAMES = frozenset({"localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback"})
_BLOCKED_SUFFIXES = (".local", ".internal", ".localhost", ".lan", ".home.arpa")
_NUMBER_RE = re.compile(r"-?\d[\d\s,._]*")


def _is_disallowed_ip(ip_str: str) -> bool:
    ip = ipaddress.ip_address(ip_str)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def validate_url_ssrf(
    url: str,
    allow_private: bool = False,
    resolver: Callable[..., list[Any]] = socket.getaddrinfo,
) -> str:
    """Validate URL scheme and verify resolved IPs are public (unless allow_private=True)."""
    parsed = urlparse(url.strip())
    if parsed.scheme not in {"http", "https"}:
        raise SSRFError("Only http:// and https:// URLs are allowed.")
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise SSRFError("URL must include a valid hostname.")

    if allow_private:
        return url.strip()

    if host in _BLOCKED_HOSTNAMES or any(host.endswith(suffix) for suffix in _BLOCKED_SUFFIXES):
        raise SSRFError(f"Blocked local hostname: {host}")

    # Direct IP literal check
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        if _is_disallowed_ip(host):
            raise SSRFError(f"Blocked non-public IP address: {host}")
        return url.strip()

    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    try:
        infos = resolver(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise SSRFError(f"Could not resolve hostname {host}: {exc}") from exc

    if not infos:
        raise SSRFError(f"Hostname resolved to no addresses: {host}")

    for info in infos:
        sockaddr = info[4]
        ip_str = sockaddr[0]
        if _is_disallowed_ip(ip_str):
            raise SSRFError(f"Hostname {host} resolves to blocked IP: {ip_str}")

    return url.strip()


def compute_content_hash(body: str) -> str:
    """Return SHA-256 hex digest of normalized text."""
    return hashlib.sha256(body.encode("utf-8", errors="ignore")).hexdigest()


def match_keyword(body: str, pattern: str) -> bool:
    """Match a regex (prefixed with 're:') or case-insensitive substring."""
    if not pattern:
        raise ExtractionError("Keyword pattern cannot be empty.")
    if pattern.startswith("re:"):
        expr = pattern[3:]
        if not expr:
            raise ExtractionError("Regex pattern after 're:' cannot be empty.")
        return re.search(expr, body, flags=re.IGNORECASE | re.DOTALL) is not None
    return pattern.lower() in body.lower()


def _parse_number(raw: Any) -> float:
    if isinstance(raw, bool):
        raise ExtractionError("Boolean value is not numeric.")
    if isinstance(raw, (int, float)):
        return float(raw)
    text = str(raw).strip()
    match = _NUMBER_RE.search(text)
    if not match:
        raise ExtractionError(f"No numeric value found in {text!r}")
    token = match.group(0).replace(" ", "").replace("_", "")
    # Handle European decimal comma (e.g. 1299,50) vs thousands comma (e.g. 1,299.50)
    if "," in token and "." in token:
        if token.rfind(",") > token.rfind("."):
            token = token.replace(".", "").replace(",", ".")
        else:
            token = token.replace(",", "")
    elif "," in token:
        parts = token.split(",")
        if len(parts) == 2 and len(parts[1]) in {1, 2}:
            token = token.replace(",", ".")
        else:
            token = token.replace(",", "")
    try:
        return float(token)
    except ValueError as exc:
        raise ExtractionError(f"Could not parse float from {token!r}") from exc


def extract_numeric_value(body: str, pattern: str) -> float:
    """Extract a numeric value using either 'json:<dot.path>' or a regular expression."""
    if not pattern:
        raise ExtractionError("Value extraction pattern cannot be empty.")

    if pattern.startswith("json:"):
        path = pattern[5:].strip()
        if not path:
            raise ExtractionError("JSON path after 'json:' cannot be empty.")
        try:
            current: Any = json.loads(body)
        except json.JSONDecodeError as exc:
            raise ExtractionError(f"Response is not valid JSON: {exc}") from exc

        for segment in path.split("."):
            if isinstance(current, dict):
                if segment not in current:
                    raise ExtractionError(f"JSON key {segment!r} not found in path {path!r}")
                current = current[segment]
            elif isinstance(current, list):
                try:
                    idx = int(segment)
                except ValueError as exc:
                    raise ExtractionError(f"Expected list index, got {segment!r}") from exc
                if idx < 0 or idx >= len(current):
                    raise ExtractionError(f"List index {idx} out of range in path {path!r}")
                current = current[idx]
            else:
                raise ExtractionError(f"Cannot traverse into {type(current).__name__} at {segment!r}")
        return _parse_number(current)

    expr = pattern[3:] if pattern.startswith("re:") else pattern
    match = re.search(expr, body, flags=re.IGNORECASE | re.DOTALL)
    if not match:
        raise ExtractionError(f"Regex {expr!r} did not match response body.")
    raw = match.group(1) if match.lastindex and match.lastindex >= 1 else match.group(0)
    return _parse_number(raw)


def evaluate_threshold(
    current: float,
    operator: str,
    threshold: float | None,
    previous: float | None = None,
) -> bool:
    """Evaluate numeric alert condition."""
    if operator == "changed":
        return previous is not None and current != previous
    if threshold is None:
        raise ExtractionError(f"Operator {operator!r} requires a numeric threshold.")
    if operator == "<":
        return current < threshold
    if operator == ">":
        return current > threshold
    if operator == "<=":
        return current <= threshold
    if operator == ">=":
        return current >= threshold
    raise ExtractionError(f"Unsupported operator: {operator!r}")


def _local_name(tag: str) -> str:
    if "}" in tag:
        return tag.rsplit("}", 1)[1].lower()
    return tag.lower()


def _child_text(element: ET.Element, names: set[str]) -> str:
    for child in element:
        if _local_name(child.tag) in names:
            return (child.text or "").strip()
    return ""


def parse_feed_entries(xml_text: str) -> list[FeedEntry]:
    """Parse RSS 2.0 or Atom feed XML into normalized FeedEntry objects."""
    if "<!ENTITY" in xml_text.upper():
        raise ExtractionError("XML entity declarations are rejected for security.")
    try:
        root = ET.fromstring(xml_text.strip())
    except ET.ParseError as exc:
        raise ExtractionError(f"Invalid RSS/Atom XML: {exc}") from exc

    entries: list[FeedEntry] = []
    root_name = _local_name(root.tag)

    if root_name == "rss" or root_name == "rdf":
        for elem in root.iter():
            if _local_name(elem.tag) != "item":
                continue
            title = _child_text(elem, {"title"}) or "(untitled)"
            link = _child_text(elem, {"link"})
            guid = _child_text(elem, {"guid", "id"})
            published = _child_text(elem, {"pubdate", "date", "updated"})
            key = guid or link or hashlib.sha256(f"{title}|{published}".encode("utf-8")).hexdigest()
            entries.append(FeedEntry(key=key, title=title, link=link, published=published))
    elif root_name == "feed":
        for elem in root:
            if _local_name(elem.tag) != "entry":
                continue
            title = _child_text(elem, {"title"}) or "(untitled)"
            entry_id = _child_text(elem, {"id"})
            published = _child_text(elem, {"updated", "published"})
            link = ""
            for child in elem:
                if _local_name(child.tag) == "link":
                    href = (child.attrib.get("href") or "").strip()
                    rel = (child.attrib.get("rel") or "alternate").strip()
                    if href and (not link or rel == "alternate"):
                        link = href
                    elif not link and (child.text or "").strip():
                        link = (child.text or "").strip()
            key = entry_id or link or hashlib.sha256(f"{title}|{published}".encode("utf-8")).hexdigest()
            entries.append(FeedEntry(key=key, title=title, link=link, published=published))
    else:
        raise ExtractionError(f"Unsupported feed root element: <{root.tag}>")

    return entries
