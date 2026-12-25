"""Linux auth.log / sshd / sudo syslog parser."""

from __future__ import annotations

import re
from datetime import datetime, timezone

from engine.models import NormalizedEvent

_SYSLOG_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+(?P<proc>[\w./-]+)(?:\[(?P<pid>\d+)\])?:\s+(?P<msg>.*)$"
)
_ISO_SYSLOG_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}))\s+(?P<host>\S+)\s+(?P<proc>[\w./-]+)(?:\[(?P<pid>\d+)\])?:\s+(?P<msg>.*)$"
)
_SSH_FAILED_RE = re.compile(
    r"Failed\s+(?P<method>\S+)\s+for\s+(?:invalid user\s+)?(?P<user>\S+)\s+from\s+(?P<ip>[0-9a-fA-F:.]+)(?:\s+port\s+(?P<port>\d+))?"
)
_SSH_ACCEPTED_RE = re.compile(
    r"Accepted\s+(?P<method>\S+)\s+for\s+(?P<user>\S+)\s+from\s+(?P<ip>[0-9a-fA-F:.]+)(?:\s+port\s+(?P<port>\d+))?"
)
_SSH_INVALID_RE = re.compile(r"Invalid user\s+(?P<user>\S+)\s+from\s+(?P<ip>[0-9a-fA-F:.]+)(?:\s+port\s+(?P<port>\d+))?")
_SUDO_RE = re.compile(r"^\s*(?P<user>\S+)\s*:\s*.*COMMAND=(?P<cmd>.+)$")


def _parse_ts(ts_str: str) -> datetime:
    if "T" in ts_str:
        dt = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
        return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    now = datetime.now(timezone.utc)
    dt = datetime.strptime(f"{now.year} {ts_str}", "%Y %b %d %H:%M:%S")
    return dt.replace(tzinfo=timezone.utc)


def parse_linux_auth(line: str) -> NormalizedEvent | None:
    """Parse a Linux auth.log / syslog line into a NormalizedEvent."""
    text = line.strip()
    if not text:
        return None
    # Strip optional RFC3164 PRI header e.g. <34>
    text = re.sub(r"^<\d+>", "", text)

    match = _ISO_SYSLOG_RE.match(text) or _SYSLOG_RE.match(text)
    if not match:
        return None

    ts = _parse_ts(match.group("ts"))
    host = match.group("host")
    proc = match.group("proc")
    msg = match.group("msg")

    base = dict(
        timestamp=ts,
        source_type="linux_auth",
        host=host,
        process_name=proc,
        message=msg,
        raw=line.strip(),
        protocol="tcp" if "ssh" in proc.lower() else None,
        dst_port=22 if "ssh" in proc.lower() else None,
    )

    if proc.lower().startswith("sshd"):
        if m := _SSH_FAILED_RE.search(msg):
            return NormalizedEvent(
                **base,
                event_type="auth_login",
                action="ssh_login_failed",
                outcome="failure",
                user=m.group("user"),
                src_ip=m.group("ip"),
                src_port=int(m.group("port")) if m.group("port") else None,
                tags=["auth", "ssh", "failed_login"],
                metadata={"auth_method": m.group("method"), "invalid_user": "invalid user" in msg.lower()},
            )
        if m := _SSH_ACCEPTED_RE.search(msg):
            return NormalizedEvent(
                **base,
                event_type="auth_login",
                action="ssh_login_success",
                outcome="success",
                user=m.group("user"),
                src_ip=m.group("ip"),
                src_port=int(m.group("port")) if m.group("port") else None,
                tags=["auth", "ssh", "login_success"],
                metadata={"auth_method": m.group("method")},
            )
        if m := _SSH_INVALID_RE.search(msg):
            return NormalizedEvent(
                **base,
                event_type="auth_login",
                action="ssh_invalid_user",
                outcome="failure",
                user=m.group("user"),
                src_ip=m.group("ip"),
                src_port=int(m.group("port")) if m.group("port") else None,
                tags=["auth", "ssh", "invalid_user"],
            )

    if proc.lower().startswith("sudo") and (m := _SUDO_RE.search(msg)):
        cmd = m.group("cmd").strip()
        return NormalizedEvent(
            **base,
            event_type="privilege_escalation",
            action="sudo_command",
            outcome="success" if "authentication failure" not in msg.lower() else "failure",
            user=m.group("user"),
            command_line=cmd,
            tags=["sudo", "privilege"],
        )

    if "useradd" in proc.lower() or "new user:" in msg.lower():
        user_match = re.search(r"name=([^,\s]+)", msg)
        return NormalizedEvent(
            **base,
            event_type="account_management",
            action="user_created",
            outcome="success",
            user=user_match.group(1) if user_match else None,
            tags=["account", "persistence"],
        )

    return NormalizedEvent(**base, event_type="syslog", action="system_event", outcome="unknown", tags=["linux", "syslog"])
