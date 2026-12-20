import json
from threat_monitor import (
    parse_eve_logs, calculate_risk, get_risk_level, get_external_ip, is_public_ip,
)

SAMPLE = {
    "event_type": "alert",
    "src_ip": "192.168.0.53",
    "dest_ip": "88.214.241.199",
    "alert": {
        "signature": "ET TROJAN Poweliks Clickfraud CnC M4",
        "category": "A Network Trojan was detected",
        "severity": 1,
    },
}

CFG = {"thresholds": {"risk_critical": 80, "risk_high": 60, "risk_medium": 30}}


def test_parse(tmp_path):
    f = tmp_path / "eve.json"
    f.write_text(json.dumps(SAMPLE), encoding="utf-8")
    threats = parse_eve_logs(str(f))
    assert len(threats) == 1
    assert list(threats.values())[0]["src_ip"] == "192.168.0.53"


def test_missing_file():
    assert len(parse_eve_logs("no_such_file.json")) == 0


def test_trojan_riskier_than_policy():
    trojan = calculate_risk(1, "A Network Trojan was detected", 10, 10)
    policy = calculate_risk(1, "Potential Corporate Privacy Violation", 10, 10)
    assert trojan > policy


def test_severity_order():
    assert calculate_risk(1, "Web Application Attack", 5, 10) > \
           calculate_risk(3, "Web Application Attack", 5, 10)


def test_risk_levels():
    assert get_risk_level(85, CFG) == "Критический"
    assert get_risk_level(65, CFG) == "Высокий"
    assert get_risk_level(40, CFG) == "Средний"
    assert get_risk_level(10, CFG) == "Низкий"


def test_external_ip():
    assert get_external_ip({"src_ip": "192.168.0.53", "dest_ip": "88.214.241.199"}) == "88.214.241.199"
    assert get_external_ip({"src_ip": "217.195.49.103", "dest_ip": "192.168.0.2"}) == "217.195.49.103"
    assert get_external_ip({"src_ip": "192.168.0.54", "dest_ip": "255.255.255.255"}) is None
    assert is_public_ip("8.8.8.8") is True
    assert is_public_ip("192.168.1.1") is False