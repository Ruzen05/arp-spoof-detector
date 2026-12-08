"""Pydantic models for ARP cache entries, raw frames, alerts, and baselines."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Literal

from pydantic import BaseModel, Field


class ArpEntry(BaseModel):
    """Normalized IP-to-MAC mapping observed from ARP table or frame."""

    ip: str
    mac: str
    interface: str = "eth0"
    entry_type: str = "dynamic"
    vendor: str = "Unknown"
    observed_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class ArpFrame(BaseModel):
    """Decoded raw ARP packet payload."""

    opcode: Literal["request", "reply"]
    sender_mac: str
    sender_ip: str
    target_mac: str
    target_ip: str
    is_gratuitous: bool = False


class SpoofAlert(BaseModel):
    """Security alert triggered by a suspicious MAC-to-IP mapping anomaly."""

    id: int | None = None
    severity: Literal["critical", "high", "medium", "info"]
    alert_type: Literal["mac_conflict", "gateway_spoof", "mac_multi_ip", "new_device"]
    ip: str
    expected_mac: str | None = None
    observed_mac: str
    message: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class InspectionResult(BaseModel):
    """Aggregate summary of inspecting a snapshot of ARP observations."""

    entries_checked: int = 0
    alerts: list[SpoofAlert] = Field(default_factory=list)
    new_devices: list[str] = Field(default_factory=list)
