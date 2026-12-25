"""Shared helpers for log parsers."""

from __future__ import annotations

from datetime import UTC, datetime

_SYSLOG_MONTHS = {
    "jan": 1,
    "feb": 2,
    "mar": 3,
    "apr": 4,
    "may": 5,
    "jun": 6,
    "jul": 7,
    "aug": 8,
    "sep": 9,
    "oct": 10,
    "nov": 11,
    "dec": 12,
}


def parse_timestamp(value: str | float | int | None) -> datetime:
    """Parse ISO-8601, Apache/Nginx CLF, epoch, or syslog timestamps into UTC."""
    now = datetime.now(UTC)
    if value is None or value == "":
        return now

    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(float(value), tz=UTC)

    text = str(value).strip()
    if not text:
        return now

    # Numeric epoch string (e.g., Zeek ts)
    try:
        num = float(text)
        if num > 1_000_000_000:
            return datetime.fromtimestamp(num, tz=UTC)
    except ValueError:
        pass

    # ISO-8601 (handling trailing Z)
    try:
        iso = text[:-1] + "+00:00" if text.endswith("Z") else text
        dt = datetime.fromisoformat(iso)
        return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)
    except ValueError:
        pass

    # Nginx / Apache CLF: 25/Dec/2026:10:24:01 +0000
    for fmt in ("%d/%b/%Y:%H:%M:%S %z", "%d/%b/%Y:%H:%M:%S", "%Y-%m-%d %H:%M:%S"):
        try:
            dt = datetime.strptime(text, fmt)
            return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)
        except ValueError:
            continue

    # Traditional syslog: "Dec 25 10:24:01"
    parts = text.split()
    if len(parts) >= 3 and parts[0].lower()[:3] in _SYSLOG_MONTHS:
        try:
            month = _SYSLOG_MONTHS[parts[0].lower()[:3]]
            day = int(parts[1])
            hh, mm, ss = (int(x) for x in parts[2].split(":"))
            return datetime(now.year, month, day, hh, mm, ss, tzinfo=UTC)
        except (ValueError, IndexError):
            pass

    return now
