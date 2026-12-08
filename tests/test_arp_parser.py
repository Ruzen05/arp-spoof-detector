"""Tests for cross-platform ARP cache parsing and raw ARP frame encoding/decoding."""

from __future__ import annotations

from arp_spoof_detector.models import ArpFrame
from arp_spoof_detector.services.arp_table import (
    decode_arp_packet,
    encode_arp_packet,
    normalize_mac,
    parse_arp_a_output,
    parse_proc_net_arp,
)


def test_parse_windows_and_linux_arp_outputs() -> None:
    win_sample = """
Interface: 192.168.1.50 --- 0x6
  Internet Address      Physical Address      Type
  192.168.1.1           00-1a-2b-11-22-33     dynamic
  192.168.1.255         ff-ff-ff-ff-ff-ff     static
  224.0.0.22            01-00-5e-00-00-16     static
"""
    entries = parse_arp_a_output(win_sample)
    assert len(entries) == 1
    assert entries[0].ip == "192.168.1.1"
    assert entries[0].mac == "00:1a:2b:11:22:33"
    assert entries[0].vendor == "Cisco"

    proc_sample = (
        "IP address       HW type     Flags       HW address            Mask     Device\n"
        "10.0.0.1         0x1         0x2         08:00:27:12:34:56     *        eth0\n"
        "10.0.0.2         0x1         0x0         00:00:00:00:00:00     *        eth0\n"
    )
    linux_entries = parse_proc_net_arp(proc_sample)
    assert len(linux_entries) == 1
    assert linux_entries[0].vendor == "Oracle VirtualBox"


def test_raw_arp_frame_roundtrip_and_gratuitous_flag() -> None:
    frame = ArpFrame(
        opcode="reply",
        sender_mac="00:0C:29:AA:BB:CC",
        sender_ip="192.168.1.1",
        target_mac="00:00:00:00:00:00",
        target_ip="192.168.1.1",
        is_gratuitous=True,
    )
    wire = encode_arp_packet(frame)
    decoded = decode_arp_packet(wire)
    assert decoded.opcode == "reply"
    assert decoded.sender_mac == normalize_mac("00-0c-29-aa-bb-cc")
    assert decoded.sender_ip == "192.168.1.1"
    assert decoded.is_gratuitous is True
