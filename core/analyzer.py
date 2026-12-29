"""Analyse statique et prudente des courriels EML."""
from __future__ import annotations

from email import policy
from email.parser import BytesParser
from html.parser import HTMLParser
from hashlib import sha256
from email.utils import parseaddr
from urllib.parse import urlparse
import ipaddress
import re


class StaticHTMLExtractor(HTMLParser):
    """Extrait texte et URL sans navigateur, rendu HTML ni exécution de script."""
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.text_parts: list[str] = []
        self.urls: list[str] = []
        self._ignored_depth = 0

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag.lower() in {"script", "style", "noscript"}:
            self._ignored_depth += 1
        for attr in ("href", "src", "action", "formaction"):
            value = attrs.get(attr)
            if value:
                self.urls.append(value.strip())

    def handle_endtag(self, tag):
        if tag.lower() in {"script", "style", "noscript"} and self._ignored_depth:
            self._ignored_depth -= 1

    def handle_data(self, data):
        if not self._ignored_depth and data.strip():
            self.text_parts.append(data.strip())


def _domain(address: str) -> str:
    parsed = parseaddr(address or "")[1]
    return parsed.rsplit("@", 1)[-1].lower().strip(".") if "@" in parsed else ""


def _decode(part) -> str:
    try:
        payload = part.get_payload(decode=True)
        if payload is None:
            raw = part.get_payload()
            return raw if isinstance(raw, str) else ""
        charset = part.get_content_charset() or "utf-8"
        return payload.decode(charset, errors="replace")
    except Exception:
        return ""


def analyze_eml(raw: bytes) -> dict:
    """Retourne une analyse locale. Ne contacte aucune URL et n'ouvre aucun fichier."""
    msg = BytesParser(policy=policy.default).parsebytes(raw)
    plain_parts, html_parts, urls, attachments = [], [], [], []

    for part in msg.walk():
        if part.is_multipart():
            continue
        filename = part.get_filename()
        disposition = part.get_content_disposition()
        content_type = part.get_content_type()

        if filename or disposition == "attachment":
            payload = part.get_payload(decode=True) or b""
            attachments.append({
                "filename": filename or "(sans nom)",
                "content_type": content_type,
                "size_bytes": len(payload),
                "sha256": sha256(payload).hexdigest(),
                "note": "Métadonnées et empreinte uniquement ; fichier non exécuté ni ouvert."
            })
            continue

        if content_type == "text/plain":
            plain_parts.append(_decode(part))
        elif content_type == "text/html":
            html = _decode(part)
            extractor = StaticHTMLExtractor()
            try:
                extractor.feed(html)
            except Exception:
                pass
            html_parts.extend(extractor.text_parts)
            urls.extend(extractor.urls)

    body_text = "\n".join(plain_parts + html_parts)
    urls.extend(re.findall(r"https?://[^\s<>'\"()]+", "\n".join(plain_parts)))
    urls = list(dict.fromkeys(u.rstrip(".,;:!?") for u in urls if u.strip()))

    sender = msg.get("From", "")
    reply_to = msg.get("Reply-To", "")
    sender_domain = _domain(sender)
    reply_domain = _domain(reply_to)
    auth_results = str(msg.get("Authentication-Results", ""))
    received_spf = str(msg.get("Received-SPF", ""))

    url_details = []
    for value in urls:
        parsed = urlparse(value if "://" in value else "//" + value)
        host = (parsed.hostname or "").lower().rstrip(".")
        flags = []
        if parsed.username or parsed.password:
            flags.append("identifiants intégrés dans l'URL")
        if host.startswith("xn--") or ".xn--" in host:
            flags.append("nom de domaine internationalisé/punycode")
        try:
            ipaddress.ip_address(host)
            flags.append("hôte sous forme d'adresse IP")
        except ValueError:
            pass
        if parsed.scheme and parsed.scheme.lower() == "http":
            flags.append("URL sans HTTPS")
        if host and sender_domain and host != sender_domain and not host.endswith("." + sender_domain):
            flags.append("domaine différent de celui de l'expéditeur")
        if host in {"bit.ly", "tinyurl.com", "t.co", "ow.ly", "is.gd"}:
            flags.append("service de raccourcissement d'URL")
        url_details.append({"url": value, "host": host, "signals": flags})

    urgency_terms = [
        "urgent", "immédiatement", "immediatement", "suspendu", "suspension",
        "vérifiez", "verifiez", "mot de passe", "paiement", "dernier avertissement",
        "action requise", "dans les 24 heures"
    ]
    lower_body = body_text.lower()
    urgency_hits = sorted({term for term in urgency_terms if term in lower_body})

    return {
        "subject": str(msg.get("Subject", "")),
        "from": sender,
        "reply_to": reply_to,
        "sender_domain": sender_domain,
        "reply_domain": reply_domain,
        "reply_to_mismatch": bool(reply_domain and sender_domain and reply_domain != sender_domain),
        "date": str(msg.get("Date", "")),
        "message_id": str(msg.get("Message-ID", "")),
        "message_sha256": sha256(raw).hexdigest(),
        "authentication_results": auth_results,
        "received_spf": received_spf,
        "authentication_note": (
            "Ces champs sont des déclarations contenues dans les en-têtes. "
            "PhishGuard ne vérifie pas indépendamment SPF/DMARC et n'effectue pas "
            "de validation cryptographique DKIM."
        ),
        "urls": url_details,
        "attachments": attachments,
        "urgency_terms": urgency_hits,
        "body_excerpt": body_text[:1200],
        "body_text": body_text,
    }
