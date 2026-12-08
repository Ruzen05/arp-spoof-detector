"""Cross-platform ARP table readers and raw Ethernet/ARP frame decoders."""

from __future__ import annotations

import ipaddress
import platform
import re
import socket
import struct
import subprocess
from pathlib import Path

from arp_spoof_detector.models import ArpEntry, ArpFrame

_MAC_SEP_RE = re.compile(r"[:\-]")
_WIN_LINE_RE = re.compile(
    r"^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})\s+(\S+)"
)
_UNIX_ARP_RE = re.compile(
    r"\((\d{1,3}(?:\.\d{1,3}){3})\)\s+at\s+([0-9a-fA-F:]{17})\b.*?(?:\bon\s+(\S+))?"
)
_IP_NEIGH_RE = re.compile(
    r"^(\d{1,3}(?:\.\d{1,3}){3})\s+dev\s+(\S+)\s+lladdr\s+([0-9a-fA-F:]{17})\b"
)

_OUI_VENDORS = {
    "00:0C:29": "VMware",
    "00:50:56": "VMware",
    "08:00:27": "Oracle VirtualBox",
    "52:54:00": "QEMU / KVM",
    "B8:27:EB": "Raspberry Pi",
    "DC:A6:32": "Raspberry Pi",
    "00:1A:2B": "Cisco",
    "F4:F2:6D": "TP-Link",
    "3C:5A:B4": "Google",
    "D8:3A:DD": "Raspberry Pi",
}


def normalize_mac(mac: str) -> str:
    """Normalize MAC address to lowercase colon-separated `aa:bb:cc:dd:ee:ff`."""
    cleaned = _MAC_SEP_RE.sub("", mac.strip().lower())
    if len(cleaned) != 12 or any(c not in "0123456789abcdef" for c in cleaned):
        raise ValueError(f"Invalid MAC address: {mac!r}")
    return ":".join(cleaned[i : i + 2] for i in range(0, 12, 2))


def lookup_vendor(mac: str) -> str:
    """Resolve OUI prefix against built-in common vendor database."""
    norm = normalize_mac(mac).upper()
    prefix = norm[:8]
    if prefix in _OUI_VENDORS:
        return _OUI_VENDORS[prefix]
    first_octet = int(norm[:2], 16)
    if first_octet & 0x02:
        return "Locally Administered"
    return "Unknown"


def is_multicast_or_broadcast(ip: str, mac: str) -> bool:
    """Return True if IP/MAC represents broadcast or multicast rather than host."""
    norm_mac = normalize_mac(mac)
    if norm_mac == "ff:ff:ff:ff:ff:ff" or norm_mac.startswith(("01:00:5e", "33:33:")):
        return True
    addr = ipaddress.ip_address(ip)
    return addr.is_multicast or ip.endswith(".255")


def parse_arp_a_output(text: str) -> list[ArpEntry]:
    """Parse `arp -a` (Windows or BSD/macOS) or `ip neigh` output into ArpEntry objects."""
    entries: list[ArpEntry] = []
    current_iface = "eth0"

    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.lower().startswith("interface:"):
            parts = line.split()
            if len(parts) >= 2:
                current_iface = parts[1]
            continue

        m_win = _WIN_LINE_RE.match(line)
        if m_win:
            ip, mac, kind = m_win.groups()
            norm = normalize_mac(mac)
            if not is_multicast_or_broadcast(ip, norm):
                entries.append(
                    ArpEntry(
                        ip=ip,
                        mac=norm,
                        interface=current_iface,
                        entry_type=kind.lower(),
                        vendor=lookup_vendor(norm),
                    )
                )
            continue

        m_unix = _UNIX_ARP_RE.search(line)
        if m_unix:
            ip, mac, iface = m_unix.groups()
            norm = normalize_mac(mac)
            if not is_multicast_or_broadcast(ip, norm):
                entries.append(
                    ArpEntry(
                        ip=ip,
                        mac=norm,
                        interface=iface or current_iface,
                        entry_type="dynamic",
                        vendor=lookup_vendor(norm),
                    )
                )
            continue

        m_neigh = _IP_NEIGH_RE.match(line)
        if m_neigh:
            ip, iface, mac = m_neigh.groups()
            norm = normalize_mac(mac)
            if not is_multicast_or_broadcast(ip, norm):
                entries.append(
                    ArpEntry(
                        ip=ip,
                        mac=norm,
                        interface=iface,
                        entry_type="dynamic",
                        vendor=lookup_vendor(norm),
                    )
                )

    return entries


def parse_proc_net_arp(text: str) -> list[ArpEntry]:
    """Parse Linux `/proc/net/arp` contents."""
    entries: list[ArpEntry] = []
    for idx, line in enumerate(text.splitlines()):
        if idx == 0 or not line.strip():
            continue
        cols = line.split()
        if len(cols) < 6:
            continue
        ip, _hw, flags, mac, _mask, dev = cols[:6]
        if mac == "00:00:00:00:00:00" or flags == "0x0":
            continue
        try:
            norm = normalize_mac(mac)
        except ValueError:
            continue
        if not is_multicast_or_broadcast(ip, norm):
            entries.append(
                ArpEntry(
                    ip=ip,
                    mac=norm,
                    interface=dev,
                    entry_type="static" if flags == "0x6" else "dynamic",
                    vendor=lookup_vendor(norm),
                )
            )
    return entries


def read_system_arp_table() -> list[ArpEntry]:
    """Read the host OS ARP cache without needing elevated privileges."""
    proc_arp = Path("/proc/net/arp")
    if platform.system() == "Linux" and proc_arp.exists():
        return parse_proc_net_arp(proc_arp.read_text(encoding="utf-8", errors="replace"))

    proc = subprocess.run(
        ["arp", "-a"],
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )
    return parse_arp_a_output(proc.stdout)


def decode_arp_packet(raw_packet: bytes) -> ArpFrame:
    """Decode a 28-byte ARP payload (or 42-byte Ethernet+ARP frame)."""
    offset = 14 if len(raw_packet) >= 42 and raw_packet[12:14] == b"\x08\x06" else 0
    if len(raw_packet) - offset < 28:
        raise ValueError("ARP packet shorter than 28 bytes")

    htype, ptype, hlen, plen, oper = struct.unpack("!HHBBH", raw_packet[offset : offset + 8])
    if htype != 1 or ptype != 0x0800 or hlen != 6 or plen != 4:
        raise ValueError("Only Ethernet/IPv4 ARP frames are supported")

    sha, spa, tha, tpa = struct.unpack("!6s4s6s4s", raw_packet[offset + 8 : offset + 28])
    sender_mac = ":".join(f"{b:02x}" for b in sha)
    target_mac = ":".join(f"{b:02x}" for b in tha)
    sender_ip = socket.inet_ntoa(spa)
    target_ip = socket.inet_ntoa(tpa)
    opcode = "request" if oper == 1 else "reply"
    return ArpFrame(
        opcode=opcode,
        sender_mac=sender_mac,
        sender_ip=sender_ip,
        target_mac=target_mac,
        target_ip=target_ip,
        is_gratuitous=(sender_ip == target_ip),
    )


def encode_arp_packet(frame: ArpFrame) -> bytes:
    """Serialize an ArpFrame into a 42-byte Ethernet + ARP wire frame (useful for tests)."""
    oper = 1 if frame.opcode == "request" else 2
    sha = bytes.fromhex(normalize_mac(frame.sender_mac).replace(":", ""))
    tha = bytes.fromhex(normalize_mac(frame.target_mac).replace(":", ""))
    spa = socket.inet_aton(frame.sender_ip)
    tpa = socket.inet_aton(frame.target_ip)
    eth = b"\xff\xff\xff\xff\xff\xff" + sha + b"\x08\x06"
    arp = struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, oper, sha, spa, tha, tpa)
    return eth + arp
