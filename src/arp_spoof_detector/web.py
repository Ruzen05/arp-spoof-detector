"""FastAPI web dashboard and REST API for ARP spoof monitoring."""

from __future__ import annotations

import html

from fastapi import FastAPI
from fastapi.responses import HTMLResponse

from arp_spoof_detector.config import DetectorConfig
from arp_spoof_detector.models import ArpEntry
from arp_spoof_detector.services.detector import ArpSpoofDetector


def create_web_app(config: DetectorConfig | None = None) -> FastAPI:
    """Create FastAPI monitor dashboard for ARP bindings and alerts."""
    cfg = config or DetectorConfig.from_env()
    detector = ArpSpoofDetector(config=cfg)
    app = FastAPI(title="ARP Spoof Detector", version="0.1.0")
    app.state.detector = detector

    @app.get("/", response_class=HTMLResponse)
    def dashboard() -> str:
        bindings = detector.storage.list_bindings()
        alerts = detector.storage.list_alerts(limit=25)
        b_rows = (
            "".join(
                f"<tr><td>{html.escape(str(b['ip']))}</td><td>{html.escape(str(b['mac']))}</td>"
                f"<td>{html.escape(str(b['vendor']))}</td>"
                f"<td>{'PINNED' if b['pinned'] else 'learned'}</td></tr>"
                for b in bindings
            )
            or "<tr><td colspan='4'>No ARP bindings learned yet</td></tr>"
        )
        a_rows = (
            "".join(
                f"<li><strong>[{html.escape(a.severity.upper())}]</strong> "
                f"{html.escape(a.message)}</li>"
                for a in alerts
            )
            or "<li>No ARP spoof alerts recorded</li>"
        )
        return (
            "<!doctype html><html><head><meta charset='utf-8'>"
            "<title>ARP Spoof Detector</title>"
            "<style>body{font-family:system-ui,sans-serif;max-width:960px;margin:2rem auto;"
            "padding:0 1rem;background:#0f172a;color:#e2e8f0}table{width:100%;"
            "border-collapse:collapse;margin:1rem 0}th,td{border:1px solid #334155;"
            "padding:.6rem;text-align:left}th{background:#1e293b}</style></head>"
            "<body><h1>ARP Spoof Detector</h1>"
            "<h2>Known IP-to-MAC Bindings</h2><table><thead><tr><th>IP</th><th>MAC</th>"
            "<th>Vendor</th><th>Trust</th></tr></thead>"
            f"<tbody>{b_rows}</tbody></table>"
            f"<h2>Spoof Alerts ({len(alerts)})</h2><ul>{a_rows}</ul></body></html>"
        )

    @app.get("/api/bindings")
    def get_bindings() -> dict[str, object]:
        return {"bindings": detector.storage.list_bindings()}

    @app.get("/api/alerts")
    def get_alerts(limit: int = 50) -> dict[str, object]:
        alerts = detector.storage.list_alerts(limit=limit)
        return {"alerts": [a.model_dump(mode="json") for a in alerts]}

    @app.post("/api/inspect")
    def inspect_snapshot(entries: list[ArpEntry]) -> dict[str, object]:
        res = detector.inspect_entries(entries)
        return res.model_dump(mode="json")

    return app
