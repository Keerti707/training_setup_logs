from training_setup_logs.pii_audit import detect_pii


def test_email_detection():
    text = "contact me at test@example.com"

    findings = detect_pii(text)

    assert len(findings) > 0


def test_clean_text():
    text = "all pii has been removed"

    findings = detect_pii(text)

    assert findings == []