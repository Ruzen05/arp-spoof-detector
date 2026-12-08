"""Typer + Rich CLI for monitoring ARP tables and detecting MITM spoofing."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Annotated

import typer
import uvicorn
from rich.console import Console
from rich.table import Table

from arp_spoof_detector.config import DetectorConfig
from arp_spoof_detector.services.arp_table import parse_arp_a_output
from arp_spoof_detector.services.detector import ArpSpoofDetector, generate_spoof_simulation
from arp_spoof_detector.web import create_web_app

app = typer.Typer(
    name="arp-guard",
    help="Detect ARP cache poisoning and MAC-to-IP mapping flips on your LAN.",
    no_args_is_help=True,
)
console = Console()


def _make_detector(db_path: Path | None) -> ArpSpoofDetector:
    cfg = DetectorConfig.from_env()
    if db_path is not None:
        cfg = cfg.model_copy(update={"db_path": db_path})
    return ArpSpoofDetector(config=cfg)


@app.command()
def watch(
    cycles: Annotated[int | None, typer.Option(help="Stop after N polls")] = None,
    interval: Annotated[float, typer.Option(help="Poll interval in seconds")] = 5.0,
    db_path: Annotated[Path | None, typer.Option()] = None,
) -> None:
    """Monitor the local OS ARP table and alert whenever a MAC address flips."""
    detector = _make_detector(db_path)
    console.print(f"Monitoring system ARP table (interval={interval}s)...")
    done = 0
    while cycles is None or done < cycles:
        done += 1
        res = detector.poll_system_once()
        console.print(
            f"[cyan]Poll #{done}[/cyan]: checked {res.entries_checked} hosts, "
            f"{len(res.alerts)} alerts."
        )
        for alert in res.alerts:
            console.print(f"[bold red]{alert.severity.upper()}[/bold red]: {alert.message}")
        if cycles is not None and done >= cycles:
            break
        time.sleep(interval)


@app.command("check-file")
def check_file(
    arp_file: Annotated[Path, typer.Argument(help="Saved `arp -a` or `ip neigh` capture file")],
    db_path: Annotated[Path | None, typer.Option()] = None,
) -> None:
    """Compare a captured ARP table snapshot against the stored MAC-to-IP baseline."""
    detector = _make_detector(db_path)
    entries = parse_arp_a_output(arp_file.read_text(encoding="utf-8", errors="replace"))
    res = detector.inspect_entries(entries)
    console.print(f"Checked {res.entries_checked} ARP entries; alerts={len(res.alerts)}.")
    for alert in res.alerts:
        console.print(f"[red][{alert.severity}][/red] {alert.message}")


@app.command()
def pin(
    ip: Annotated[str, typer.Argument(help="Trusted IP (e.g., default gateway)")],
    mac: Annotated[str, typer.Argument(help="Expected MAC address")],
    db_path: Annotated[Path | None, typer.Option()] = None,
) -> None:
    """Pin an immutable static IP-to-MAC binding (e.g. router gateway)."""
    detector = _make_detector(db_path)
    entry = detector.pin_mapping(ip, mac)
    console.print(f"[green]Pinned[/green] {entry.ip} -> {entry.mac} ({entry.vendor})")


@app.command()
def simulate(db_path: Annotated[Path | None, typer.Option()] = None) -> None:
    """Replay a simulated gateway + host ARP poisoning attack safely offline."""
    detector = _make_detector(db_path)
    baseline, attacked = generate_spoof_simulation()
    detector.pin_mapping("192.168.1.1", "00:1a:2b:11:22:33")
    res_base = detector.inspect_entries(baseline)
    res_attack = detector.inspect_entries(attacked)
    console.print(
        f"Baseline learned {res_base.entries_checked} hosts; "
        f"attack triggered {len(res_attack.alerts)} alerts:"
    )
    for alert in res_attack.alerts:
        console.print(f"[bold red]{alert.severity.upper()}[/bold red]: {alert.message}")


@app.command()
def status(db_path: Annotated[Path | None, typer.Option()] = None) -> None:
    """Print stored IP-to-MAC baseline table and recent alerts."""
    detector = _make_detector(db_path)
    table = Table(title="ARP Guard - Known Bindings")
    table.add_column("IP", style="cyan")
    table.add_column("MAC", style="magenta")
    table.add_column("Vendor")
    table.add_column("Pinned")
    for row in detector.storage.list_bindings():
        table.add_row(
            str(row["ip"]),
            str(row["mac"]),
            str(row["vendor"]),
            "yes" if row["pinned"] else "no",
        )
    console.print(table)


@app.command()
def serve(
    host: Annotated[str, typer.Option()] = "127.0.0.1",
    port: Annotated[int, typer.Option()] = 8000,
) -> None:
    """Start the FastAPI ARP Spoof Detector web dashboard."""
    uvicorn.run(create_web_app(), host=host, port=port)
