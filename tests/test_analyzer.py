from core.analyzer import analyze_eml


def test_extracts_headers_and_message_hash():
    raw = (
        b"From: Service <notice@example.test>\r\n"
        b"To: user@example.test\r\n"
        b"Subject: Test\r\n"
        b"Date: Tue, 01 Jan 2025 10:00:00 +0000\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\n\r\n"
        b"Bonjour, ceci est un message de test."
    )
    result = analyze_eml(raw)
    assert result["subject"] == "Test"
    assert len(result["message_sha256"]) == 64


def test_extracts_html_href_without_rendering():
    raw = (
        b"From: sender@example.test\r\n"
        b"Subject: Lien\r\n"
        b"Content-Type: text/html; charset=utf-8\r\n\r\n"
        b'<html><body><a href="https://example.test/login">Cliquez</a></body></html>'
    )
    result = analyze_eml(raw)
    assert any(item["url"] == "https://example.test/login" for item in result["urls"])
