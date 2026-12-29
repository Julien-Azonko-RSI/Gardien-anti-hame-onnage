"""Export JSON des résultats d'investigation."""
import json
from datetime import datetime, timezone

def build_report(analysis: dict, score: dict) -> dict:
    safe_analysis = {k: v for k, v in analysis.items() if k not in {"body_text", "body_excerpt"}}
    return {
        "tool": "PhishGuard",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "analysis": safe_analysis,
        "assessment": score,
    }

def report_json(analysis: dict, score: dict) -> str:
    return json.dumps(build_report(analysis, score), ensure_ascii=False, indent=2)
