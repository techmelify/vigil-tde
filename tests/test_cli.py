"""CLI tests for rule validation and sample file ingestion."""

from pathlib import Path

from vigil.__main__ import main

ROOT = Path(__file__).resolve().parent.parent


def test_cli_validate_rules() -> None:
    rc = main(["validate-rules", "--rules-dir", str(ROOT / "rules")])
    assert rc == 0


def test_cli_ingest_all_samples(tmp_path: Path) -> None:
    db = tmp_path / "cli.db"
    samples = [
        str(ROOT / "samples" / "auth.log"),
        str(ROOT / "samples" / "access.log"),
        str(ROOT / "samples" / "endpoint_events.jsonl"),
        str(ROOT / "samples" / "zeek_conn.log"),
    ]
    rc = main(["ingest", "--db", str(db), *samples])
    assert rc == 0
    assert db.exists()
