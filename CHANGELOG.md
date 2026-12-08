# Changelog

## 0.1.0 - 2026-12-08

- Initial release of `arp-spoof-detector`.
- Cross-platform ARP cache parsers (`arp -a`, `ip neigh`, `/proc/net/arp`) and raw Ethernet/ARP frame parser.
- SQLite baseline tracker with MAC-to-IP conflict detection, gateway pinning, and webhook alerts.
- Built-in ARP spoofing attack simulator, Rich CLI (`arp-guard`), and FastAPI live dashboard.
