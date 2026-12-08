# arp-spoof-detector

[![CI](https://github.com/Ruzen05/arp-spoof-detector/actions/workflows/ci.yml/badge.svg)](https://github.com/Ruzen05/arp-spoof-detector/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)
![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)

A cross-platform ARP spoofing and MITM detector that tracks LAN IP-to-MAC mappings, detects unexpected MAC flips and multi-IP MAC flooding, supports gateway pinning, decodes raw Ethernet/ARP packets, and emits console, SQLite, webhook, and web-dashboard alerts.

## Architecture

```mermaid
flowchart LR
    Source["OS ARP Cache (arp -a / /proc/net/arp) or Raw ARP Frames"] --> Parser["Normalizer & IEEE OUI Vendor Lookup"]
    Parser --> Detector["ArpSpoofDetector Engine"]
    Detector --> SQLite["SQLite Known Bindings & Pinned Gateways"]
    Detector -- MAC Change / Multi-IP --> Alerts["SpoofAlert (Critical / High / Medium)"]
    Alerts --> Webhook["Optional Webhook POST"]
    Alerts --> CLI["Typer + Rich CLI"]
    Alerts --> Dashboard["FastAPI Live Security UI"]
```

## Features

- **Cross-Platform ARP Inspection**: Reads `/proc/net/arp` on Linux, `arp -a` / `ip neigh` on Windows/macOS, or raw 42-byte Ethernet+ARP frames via `struct`.
- **Gateway Pinning**: Protect critical default gateways with immutable MAC bindings (`critical` severity `gateway_spoof` alerts when hijacked).
- **MITM Multi-IP Anomaly Detection**: Flags a single attacker MAC claiming an unusual number of LAN IP addresses.
- **Offline Simulation Mode**: Test detection workflows safely with `arp-guard simulate` without sending live spoofed packets on your network.

## Quickstart

```bash
uv sync --dev

# Run a safe built-in ARP spoofing attack simulation
uv run arp-guard simulate

# Pin your router's gateway MAC and watch the local ARP table
uv run arp-guard pin 192.168.1.1 00:1a:2b:11:22:33
uv run arp-guard watch --cycles 1

# Launch the web dashboard
uv run arp-guard serve
```

## Running Tests

```bash
uv run ruff check .
uv run ruff format --check .
uv run pytest -v
```
