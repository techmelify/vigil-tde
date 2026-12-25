"""Detection rule tests verifying BOTH true positives and false-positive suppression."""

from pathlib import Path

from vigil.config import Settings
from vigil.engine import DetectionEngine

ROOT = Path(__file__).resolve().parent.parent


def _make_engine(tmp_path: Path) -> DetectionEngine:
    settings = Settings(
        db_path=tmp_path / "test.db",
        rules_dir=ROOT / "rules",
        intel_dir=ROOT / "threat_intel",
        auto_seed=False,
    )
    return DetectionEngine(settings)


def test_web_attack_rules_true_and_false_positives(tmp_path: Path) -> None:
    engine = _make_engine(tmp_path)
    try:
        # True positives
        sqli = engine.ingest_raw_lines(
            ['10.1.1.1 - - [25/Dec/2026:12:00:00 +0000] "GET /items?id=1%20UNION%20SELECT%20password%20FROM%20users HTTP/1.1" 200 500 "-" "curl/8"']
        )
        assert sqli["alerts_triggered"] == 1

        xss = engine.ingest_raw_lines(
            ['10.1.1.2 - - [25/Dec/2026:12:00:05 +0000] "GET /search?q=%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1" 200 500 "-" "Mozilla/5.0"']
        )
        assert xss["alerts_triggered"] == 1

        lfi = engine.ingest_raw_lines(
            ['10.1.1.3 - - [25/Dec/2026:12:00:10 +0000] "GET /static/../../etc/passwd HTTP/1.1" 403 100 "-" "curl/8"']
        )
        assert lfi["alerts_triggered"] == 1

        # False positive suppression: normal browsing should produce zero alerts
        benign = engine.ingest_raw_lines(
            [
                '10.2.2.1 - - [25/Dec/2026:12:01:00 +0000] "GET /products/shoes?color=red&page=2 HTTP/1.1" 200 4210 "-" "Mozilla/5.0"',
                '10.2.2.2 - - [25/Dec/2026:12:01:05 +0000] "GET /api/v1/health HTTP/1.1" 200 42 "-" "kube-probe/1.30"',
                '10.2.2.3 - - [25/Dec/2026:12:01:10 +0000] "GET /docs/union-membership-guide HTTP/1.1" 200 1800 "-" "Mozilla/5.0"',
            ]
        )
        assert benign["ingested"] == 3
        assert benign["alerts_triggered"] == 0
    finally:
        engine.close()


def test_powershell_and_malware_rules(tmp_path: Path) -> None:
    engine = _make_engine(tmp_path)
    try:
        # Benign process should not alert
        ok = engine.ingest_raw_lines(
            ['{"timestamp":"2026-12-25T12:00:00Z","host":"wkst-1","user":"alice","action":"process_created","process":"powershell.exe","command_line":"powershell.exe Get-Date"}']
        )
        assert ok["alerts_triggered"] == 0

        # Obfuscated download cradle triggers alert
        bad = engine.ingest_raw_lines(
            ['{"timestamp":"2026-12-25T12:00:05Z","host":"wkst-1","user":"alice","action":"process_created","process":"powershell.exe","command_line":"powershell.exe -W Hidden -EncodedCommand IEX(DownloadString)"}']
        )
        assert bad["alerts_triggered"] >= 1
    finally:
        engine.close()
