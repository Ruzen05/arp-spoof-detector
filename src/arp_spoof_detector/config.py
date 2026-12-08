"""Configuration helpers for ARP Spoof Detector."""

from __future__ import annotations

import os
from pathlib import Path

from dotenv import load_dotenv
from pydantic import BaseModel, Field

load_dotenv()


class DetectorConfig(BaseModel):
    """Settings for baseline persistence, polling, gateway pinning, and webhooks."""

    db_path: Path = Field(default_factory=lambda: Path("data/arp_guard.db"))
    poll_interval: float = Field(default=5.0, gt=0.0)
    pinned_gateway_ip: str | None = None
    pinned_gateway_mac: str | None = None
    webhook_url: str | None = None
    alert_on_new_device: bool = False
    multi_ip_threshold: int = Field(default=5, ge=2)

    @classmethod
    def from_env(cls) -> DetectorConfig:
        """Load settings from environment variables."""
        gw_ip = os.getenv("ARP_PINNED_GATEWAY_IP", "").strip() or None
        gw_mac = os.getenv("ARP_PINNED_GATEWAY_MAC", "").strip() or None
        webhook = os.getenv("ARP_WEBHOOK_URL", "").strip() or None
        alert_new = os.getenv("ARP_ALERT_ON_NEW_DEVICE", "false").strip().lower() in {
            "1",
            "true",
            "yes",
        }
        return cls(
            db_path=Path(os.getenv("ARP_DB_PATH", "data/arp_guard.db")),
            poll_interval=float(os.getenv("ARP_POLL_INTERVAL", "5.0")),
            pinned_gateway_ip=gw_ip,
            pinned_gateway_mac=gw_mac,
            webhook_url=webhook,
            alert_on_new_device=alert_new,
        )
