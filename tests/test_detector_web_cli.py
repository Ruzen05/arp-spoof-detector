"""Tests for ARP spoof detection, gateway pinning, webhook notifications, API, and CLI."""

from __future__ import annotations

from pathlib import Path

import httpx
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from arp_spoof_detector.cli import app as cli_app
from arp_spoof_detector.config import DetectorConfig
from arp_spoof_detector.models import ArpEntry, ArpFrame
from arp_spoof_detector.services.detector import ArpSpoofDetector, generate_spoof_simulation
from arp_spoof_detector.web import create_web_app


def test_detects_mac_flip_gateway_spoof_and_sends_webhook(tmp_path: Path) -> None:
    delivered: list[dict[str, object]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        import json

        delivered.append(json.loads(request.content.decode("utf-8")))
        return httpx.Response(200, json={"ok": True})

    mock_client = httpx.Client(transport=httpx.MockTransport(handler))
    cfg = DetectorConfig(
        db_path=tmp_path / "arp.db",
        pinned_gateway_ip="192.168.1.1",
        pinned_gateway_mac="00:1a:2b:11:22:33",
        webhook_url="https://alerts.example.test/webhook",
    )
    detector = ArpSpoofDetector(config=cfg, webhook_client=mock_client)

    baseline, attacked = generate_spoof_simulation()
    res_base = detector.inspect_entries(baseline)
    assert res_base.alerts == []

    res_attack = detector.inspect_entries(attacked)
    assert any(
        a.alert_type == "gateway_spoof" and a.severity == "critical" for a in res_attack.alerts
    )
    assert any(a.alert_type == "mac_conflict" and a.ip == "192.168.1.10" for a in res_attack.alerts)
    assert len(delivered) >= 2

    # Pinned gateway MAC must remain protected against poisoning
    gw = detector.storage.get_binding("192.168.1.1")
    assert gw == ("00:1a:2b:11:22:33", True)


def test_inspect_frame_web_api_and_cli(tmp_path: Path) -> None:
    cfg = DetectorConfig(db_path=tmp_path / "web_arp.db", multi_ip_threshold=3)
    detector = ArpSpoofDetector(config=cfg)
    detector.pin_mapping("10.0.0.1", "b8:27:eb:00:00:01")

    spoof_frame = ArpFrame(
        opcode="reply",
        sender_mac="00:0c:29:99:88:77",
        sender_ip="10.0.0.1",
        target_mac="ff:ff:ff:ff:ff:ff",
        target_ip="10.0.0.1",
        is_gratuitous=True,
    )
    res = detector.inspect_frame(spoof_frame)
    assert len(res.alerts) == 1
    assert res.alerts[0].alert_type == "gateway_spoof"

    web_app = create_web_app(config=cfg)
    client = TestClient(web_app)
    assert client.get("/").status_code == 200
    assert len(client.get("/api/alerts").json()["alerts"]) == 1

    post_res = client.post(
        "/api/inspect",
        json=[ArpEntry(ip="10.0.0.50", mac="00:0c:29:11:22:33").model_dump(mode="json")],
    )
    assert post_res.status_code == 200
    assert post_res.json()["new_devices"] == ["10.0.0.50"]

    runner = CliRunner()
    cli_res = runner.invoke(cli_app, ["simulate", "--db-path", str(tmp_path / "cli.db")])
    assert cli_res.exit_code == 0
    assert "GATEWAY_SPOOF" in cli_res.output or "ARP spoofing detected" in cli_res.output
