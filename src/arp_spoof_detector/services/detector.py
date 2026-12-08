"""Core ARP spoofing detection engine, baseline pinner, and attack simulator."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime

import httpx

from arp_spoof_detector.config import DetectorConfig
from arp_spoof_detector.models import ArpEntry, ArpFrame, InspectionResult, SpoofAlert
from arp_spoof_detector.services.arp_table import (
    lookup_vendor,
    normalize_mac,
    read_system_arp_table,
)
from arp_spoof_detector.services.storage import ArpStorage


class ArpSpoofDetector:
    """Monitors ARP snapshots and packets for MAC-to-IP mapping flips and anomalies."""

    def __init__(
        self,
        config: DetectorConfig | None = None,
        webhook_client: httpx.Client | None = None,
        now_fn: Callable[[], datetime] | None = None,
    ) -> None:
        self.config = config or DetectorConfig.from_env()
        self.storage = ArpStorage(self.config.db_path)
        self._webhook_client = webhook_client
        self._now = now_fn or (lambda: datetime.now(UTC))

        if self.config.pinned_gateway_ip and self.config.pinned_gateway_mac:
            self.pin_mapping(self.config.pinned_gateway_ip, self.config.pinned_gateway_mac)

    def pin_mapping(self, ip: str, mac: str, interface: str = "gw") -> ArpEntry:
        """Pin a trusted static IP-to-MAC mapping (such as default gateway)."""
        norm = normalize_mac(mac)
        entry = ArpEntry(
            ip=ip,
            mac=norm,
            interface=interface,
            entry_type="static",
            vendor=lookup_vendor(norm),
            observed_at=self._now(),
        )
        self.storage.upsert_binding(entry, pinned=True)
        return entry

    def inspect_entries(self, entries: list[ArpEntry]) -> InspectionResult:
        """Inspect a list of ARP entries against known/pinned bindings."""
        result = InspectionResult(entries_checked=len(entries))

        for entry in entries:
            norm_mac = normalize_mac(entry.mac)
            entry = entry.model_copy(
                update={
                    "mac": norm_mac,
                    "vendor": lookup_vendor(norm_mac),
                    "observed_at": self._now(),
                }
            )
            existing = self.storage.get_binding(entry.ip)

            if existing is None:
                self.storage.upsert_binding(entry, pinned=False)
                result.new_devices.append(entry.ip)
                if self.config.alert_on_new_device:
                    alert = SpoofAlert(
                        severity="info",
                        alert_type="new_device",
                        ip=entry.ip,
                        observed_mac=norm_mac,
                        message=f"New host discovered: {entry.ip} at {norm_mac} ({entry.vendor})",
                        created_at=self._now(),
                    )
                    self._record_and_notify(alert, result)
            else:
                expected_mac, is_pinned = existing
                if expected_mac != norm_mac:
                    is_gw = is_pinned or entry.ip == self.config.pinned_gateway_ip
                    severity = "critical" if is_gw else "high"
                    alert_type = "gateway_spoof" if is_gw else "mac_conflict"
                    alert = SpoofAlert(
                        severity=severity,
                        alert_type=alert_type,
                        ip=entry.ip,
                        expected_mac=expected_mac,
                        observed_mac=norm_mac,
                        message=(
                            f"ARP spoofing detected for {entry.ip}: MAC changed "
                            f"{expected_mac} -> {norm_mac} ({entry.vendor})"
                        ),
                        created_at=self._now(),
                    )
                    self._record_and_notify(alert, result)
                    # Do not overwrite pinned static MAC mappings
                    if not is_pinned:
                        self.storage.upsert_binding(entry, pinned=False)
                else:
                    self.storage.upsert_binding(entry, pinned=is_pinned)

            if self.storage.count_ips_for_mac(norm_mac) >= self.config.multi_ip_threshold:
                alert = SpoofAlert(
                    severity="medium",
                    alert_type="mac_multi_ip",
                    ip=entry.ip,
                    observed_mac=norm_mac,
                    message=(
                        f"MAC {norm_mac} now claims {self.storage.count_ips_for_mac(norm_mac)} "
                        f"distinct IPs (possible MITM ARP poisoning)"
                    ),
                    created_at=self._now(),
                )
                self._record_and_notify(alert, result)

        return result

    def inspect_frame(self, frame: ArpFrame, interface: str = "eth0") -> InspectionResult:
        """Inspect a decoded Ethernet/ARP packet (`is-at` reply or gratuitous announcement)."""
        entry = ArpEntry(
            ip=frame.sender_ip,
            mac=normalize_mac(frame.sender_mac),
            interface=interface,
            entry_type="gratuitous" if frame.is_gratuitous else frame.opcode,
            vendor=lookup_vendor(frame.sender_mac),
            observed_at=self._now(),
        )
        return self.inspect_entries([entry])

    def poll_system_once(self) -> InspectionResult:
        """Read current OS ARP cache and inspect all entries."""
        entries = read_system_arp_table()
        return self.inspect_entries(entries)

    def _record_and_notify(self, alert: SpoofAlert, result: InspectionResult) -> None:
        saved = self.storage.save_alert(alert)
        result.alerts.append(saved)
        if self.config.webhook_url:
            try:
                client = self._webhook_client or httpx.Client(timeout=3.0)
                client.post(self.config.webhook_url, json=saved.model_dump(mode="json"))
                if self._webhook_client is None:
                    client.close()
            except httpx.HTTPError:
                pass


def generate_spoof_simulation() -> tuple[list[ArpEntry], list[ArpEntry]]:
    """Build a baseline snapshot followed by a simulated MITM gateway spoof snapshot."""
    baseline = [
        ArpEntry(ip="192.168.1.1", mac="00:1a:2b:11:22:33", interface="eth0"),
        ArpEntry(ip="192.168.1.10", mac="b8:27:eb:aa:bb:01", interface="eth0"),
        ArpEntry(ip="192.168.1.25", mac="3c:5a:b4:cc:dd:02", interface="eth0"),
    ]
    attacked = [
        # Gateway IP hijacked by attacker VMware MAC
        ArpEntry(ip="192.168.1.1", mac="00:0c:29:de:ad:be", interface="eth0"),
        ArpEntry(ip="192.168.1.10", mac="00:0c:29:de:ad:be", interface="eth0"),
        ArpEntry(ip="192.168.1.25", mac="3c:5a:b4:cc:dd:02", interface="eth0"),
    ]
    return baseline, attacked
