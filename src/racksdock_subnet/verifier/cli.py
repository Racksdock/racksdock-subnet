from __future__ import annotations

import json
from pathlib import Path

import typer

from racksdock_subnet.core.schemas import EvidenceBundle

from .config import TrustConfig
from .verifiers import build_collector, build_verifier

app = typer.Typer(help="racksdock attestation tools")


@app.command()
def collect(nonce: str, out: Path = Path("evidence.json")):
    cfg = TrustConfig.from_env()
    bundle = build_collector(cfg).collect(nonce)
    out.write_text(bundle.model_dump_json(indent=1))
    typer.echo(f"wrote {out} ({len(bundle.devices)} devices)")


@app.command()
def verify(evidence: Path, nonce: str):
    cfg = TrustConfig.from_env()
    bundle = EvidenceBundle.model_validate_json(evidence.read_text())
    res = build_verifier(cfg, expected_devices=len(bundle.devices)).verify(bundle, nonce)
    typer.echo(json.dumps(res.model_dump(), indent=1))
    raise typer.Exit(0 if res.ok else 1)
