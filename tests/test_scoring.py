import unittest
from core.scoring import score_analysis

class ScoringTests(unittest.TestCase):
    def test_empty_analysis_scores_zero(self):
        result = score_analysis({})
        self.assertEqual(result["score"], 0)

    def test_reply_to_mismatch_is_scored(self):
        result = score_analysis({"reply_to_mismatch": True})
        self.assertEqual(result["score"], 20)

    def test_duplicate_url_signals_are_deduplicated(self):
        url = {"signals": ["hôte sous forme d'adresse IP"]}
        result = score_analysis({"urls": [url, url]})
        self.assertEqual(result["score"], 15)
        self.assertEqual(len(result["findings"]), 1)

    def test_url_category_is_capped(self):
        signals = [
            "hôte sous forme d'adresse IP",
            "identifiants intégrés dans l'URL",
            "nom de domaine internationalisé/punycode",
            "URL sans HTTPS",
            "service de raccourcissement d'URL",
            "domaine différent de celui de l'expéditeur",
        ]
        result = score_analysis({"urls": [{"signals": signals}]})
        self.assertLessEqual(result["score"], 35)

    def test_score_never_exceeds_100(self):
        result = score_analysis({
            "reply_to_mismatch": True,
            "urls": [{"signals": [
                "hôte sous forme d'adresse IP", "identifiants intégrés dans l'URL",
                "nom de domaine internationalisé/punycode", "URL sans HTTPS",
                "service de raccourcissement d'URL", "domaine différent de celui de l'expéditeur"
            ]}],
            "urgency_terms": ["urgent"],
            "attachments": [{"filename": "x.exe"}],
            "authentication_results": "spf=fail dmarc=fail",
        })
        self.assertLessEqual(result["score"], 100)

if __name__ == "__main__":
    unittest.main()
