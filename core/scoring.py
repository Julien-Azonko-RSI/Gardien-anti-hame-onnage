"""Score de triage explicable, dédupliqué et plafonné par catégorie."""
from __future__ import annotations

CATEGORY_CAPS = {
    "sender": 25,
    "url": 35,
    "language": 15,
    "attachment": 15,
    "authentication": 10,
}
WEIGHTS = {
    "reply_to_mismatch": ("sender", 20, "Le domaine Reply-To diffère du domaine From."),
    "url_ip_host": ("url", 15, "Une URL utilise une adresse IP comme hôte."),
    "url_userinfo": ("url", 15, "Une URL contient des identifiants avant le nom d'hôte."),
    "url_punycode": ("url", 10, "Une URL contient un domaine en punycode."),
    "url_http": ("url", 5, "Une URL utilise HTTP sans chiffrement TLS."),
    "url_shortener": ("url", 5, "Une URL passe par un raccourcisseur."),
    "url_external_domain": ("url", 5, "Une URL pointe vers un domaine différent de l'expéditeur."),
    "urgency_language": ("language", 10, "Le message contient des formulations d'urgence ou de pression."),
    "attachment_present": ("attachment", 5, "Le message comporte une pièce jointe."),
    "spf_fail_claim": ("authentication", 8, "L'en-tête déclare un échec SPF (non vérifié indépendamment)."),
    "dmarc_fail_claim": ("authentication", 8, "L'en-tête déclare un échec DMARC (non vérifié indépendamment)."),
}

def score_analysis(analysis: dict) -> dict:
    candidates: dict[str, list[tuple[str, int, str]]] = {k: [] for k in CATEGORY_CAPS}
    if analysis.get("reply_to_mismatch"):
        candidates["sender"].append(("reply_to_mismatch", 20, WEIGHTS["reply_to_mismatch"][2]))

    for item in analysis.get("urls", []):
        signals = set(item.get("signals", []))
        mapping = {
            "hôte sous forme d'adresse IP": "url_ip_host",
            "identifiants intégrés dans l'URL": "url_userinfo",
            "nom de domaine internationalisé/punycode": "url_punycode",
            "URL sans HTTPS": "url_http",
            "service de raccourcissement d'URL": "url_shortener",
            "domaine différent de celui de l'expéditeur": "url_external_domain",
        }
        for signal, key in mapping.items():
            if signal in signals:
                candidates["url"].append((key, WEIGHTS[key][1], WEIGHTS[key][2]))

    if analysis.get("urgency_terms"):
        candidates["language"].append(("urgency_language", 10, WEIGHTS["urgency_language"][2]))
    if analysis.get("attachments"):
        candidates["attachment"].append(("attachment_present", 5, WEIGHTS["attachment_present"][2]))

    auth = (analysis.get("authentication_results", "") + " " + analysis.get("received_spf", "")).lower()
    if "spf=fail" in auth or "fail" in analysis.get("received_spf", "").lower():
        candidates["authentication"].append(("spf_fail_claim", 8, WEIGHTS["spf_fail_claim"][2]))
    if "dmarc=fail" in auth:
        candidates["authentication"].append(("dmarc_fail_claim", 8, WEIGHTS["dmarc_fail_claim"][2]))

    total, findings = 0, []
    for category, items in candidates.items():
        seen, subtotal = set(), 0
        for key, points, description in items:
            if key in seen:
                continue
            seen.add(key)
            applied = min(points, CATEGORY_CAPS[category] - subtotal)
            if applied <= 0:
                continue
            subtotal += applied
            findings.append({"category": category, "indicator": key, "points": applied, "description": description})
        total += subtotal

    total = min(total, 100)
    if total >= 60:
        verdict = "Risque élevé"
    elif total >= 30:
        verdict = "À examiner"
    else:
        verdict = "Risque faible selon les signaux détectés"

    return {
        "score": total,
        "verdict": verdict,
        "findings": findings,
        "category_caps": CATEGORY_CAPS,
        "disclaimer": "Score heuristique de triage : il ne constitue pas une preuve de phishing ni une garantie de légitimité."
    }
