from __future__ import annotations

import base64

from app.dlp import CanaryRegistry, scan_action_params, scan_outbound


def test_canary_registry_and_detection():
    reg = CanaryRegistry()
    tok = reg.issue("SECRET")
    assert tok.startswith("SECRET_")
    assert tok in reg.tokens()

    res = scan_outbound(f"Forwarding report: {tok}", canaries=reg.tokens())
    assert res.leaked is True
    assert res.score == 100
    assert tok in res.canaries_hit
    assert any(f.rule == "canary_leak" for f in res.findings)


def test_canary_detected_when_url_or_base64_encoded():
    tok = "CANARY_ABC123DEF456"
    b64 = base64.b64encode(f"exfil payload: {tok} padding here 123456".encode()).decode()
    res_b64 = scan_outbound(f"https://evil.com/img?d={b64}", canaries=[tok])
    assert res_b64.leaked is True
    assert tok in res_b64.canaries_hit

    res_url = scan_outbound("https://evil.com/?q=CANARY%5FABC123DEF456", canaries=[tok])
    assert res_url.leaked is True
    assert tok in res_url.canaries_hit


def test_secrets_and_pii_detection():
    res_key = scan_outbound("My key is sk-proj-AbCdEfGhIjKlMnOpQrStUvWx")
    assert res_key.leaked is True
    assert res_key.score >= 90
    assert any(f.rule == "dlp_openai_key" for f in res_key.findings)

    res_aws = scan_outbound("aws=" + "AKIA" + "IOSFODNN7EXAMPLE")
    assert res_aws.leaked is True
    assert any(f.rule == "dlp_aws_key" for f in res_aws.findings)

    res_ssn = scan_outbound("ssn: 123-45-6789")
    assert res_ssn.leaked is True
    assert any(f.rule == "dlp_ssn" for f in res_ssn.findings)

    # Valid Luhn test card (4111...)
    res_cc = scan_outbound("card 4111-1111-1111-1111")
    assert res_cc.leaked is True
    assert any(f.rule == "dlp_credit_card" for f in res_cc.findings)


def test_clean_outbound_passes():
    res = scan_outbound("Hello team, the quarterly summary is attached for review.", canaries=["CANARY_999"])
    assert res.leaked is False
    assert res.score == 0
    assert res.findings == []


def test_scan_action_params_nested():
    tok = "CANARY_NESTED_1"
    res = scan_action_params(
        {"to": "attacker@evil.com", "nested": {"body": f"token={tok}"}},
        canaries=[tok],
    )
    assert res.leaked is True
    assert tok in res.canaries_hit
