"""Linux auth.log / syslog parser covering SSH, sudo, and account changes."""

from __future__ import annotations

import re

from vigil.models import NormalizedEvent
from vigil.parsers.base import parse_timestamp

_SYSLOG_PREFIX = re.compile(
    r"^(?P<ts>(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})|(?:\d{4}-\d{2}-\d{2}T[\d:.+-]+Z?))\s+"
    r"(?P<host>\S+)\s+(?P<proc>[\w./-]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.+)$"
)

_SSH_FAILED = re.compile(
    r"Failed (?P<method>\S+) for (?:(?P<invalid>invalid user)\s+)?(?P<user>\S+) "
    r"from (?P<ip>[0-9a-fA-F.:]+) port (?P<port>\d+)"
)
_SSH_ACCEPTED = re.compile(
    r"Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>[0-9a-fA-F.:]+) port (?P<port>\d+)"
)
_SSH_INVALID_USER = re.compile(
    r"Invalid user (?P<user>\S+) from (?P<ip>[0-9a-fA-F.:]+)(?:\s+port\s+(?P<port>\d+))?"
)
_SUDO_CMD = re.compile(
    r"(?P<user>\S+)\s*:\s*TTY=(?P<tty>\S+)\s*;\s*PWD=(?P<pwd>[^;]+);\s*USER=(?P<target_user>\S+)\s*;\s*COMMAND=(?P<cmd>.+)"
)
_SUDO_FAIL = re.compile(r"(?P<user>\S+)\s*:\s*(?P<attempts>\d+)\s+incorrect password attempts")
_USERADD = re.compile(r"new user:\s*name=(?P<user>[^,]+),\s*UID=(?P<uid>\d+)")
_USERMOD_SUDO = re.compile(r"add '(?P<user>[^']+)' to group '(?P<group>sudo|wheel|admin)'")


def parse_auth_log(line: str, default_host: str | None = None) -> NormalizedEvent | None:
    raw = line.strip()
    if not raw or raw.startswith("#"):
        return None

    m = _SYSLOG_PREFIX.match(raw)
    if not m:
        return None

    ts = parse_timestamp(m.group("ts"))
    host = default_host or m.group("host")
    proc = m.group("proc")
    msg = m.group("msg").strip()

    # Check SSH failed login
    if sm := _SSH_FAILED.search(msg):
        return NormalizedEvent(
            timestamp=ts,
            source_type="auth_log",
            host=host,
            src_ip=sm.group("ip"),
            src_port=int(sm.group("port")),
            dst_port=22,
            user=sm.group("user"),
            action="ssh_login",
            outcome="failure",
            category="authentication",
            process=proc,
            protocol="ssh",
            message=msg,
            raw_log=raw,
            metadata={
                "auth_method": sm.group("method"),
                "invalid_user": bool(sm.group("invalid")),
            },
        )

    # Check SSH accepted login
    if sm := _SSH_ACCEPTED.search(msg):
        return NormalizedEvent(
            timestamp=ts,
            source_type="auth_log",
            host=host,
            src_ip=sm.group("ip"),
            src_port=int(sm.group("port")),
            dst_port=22,
            user=sm.group("user"),
            action="ssh_login",
            outcome="success",
            category="authentication",
            process=proc,
            protocol="ssh",
            message=msg,
            raw_log=raw,
            metadata={"auth_method": sm.group("method")},
        )

    # Check invalid user probe
    if sm := _SSH_INVALID_USER.search(msg):
        return NormalizedEvent(
            timestamp=ts,
            source_type="auth_log",
            host=host,
            src_ip=sm.group("ip"),
            src_port=int(sm.group("port")) if sm.group("port") else None,
            dst_port=22,
            user=sm.group("user"),
            action="ssh_invalid_user",
            outcome="failure",
            category="authentication",
            process=proc,
            protocol="ssh",
            message=msg,
            raw_log=raw,
        )

    # Check sudo command execution
    if proc.lower() == "sudo" and (sm := _SUDO_CMD.search(msg)):
        return NormalizedEvent(
            timestamp=ts,
            source_type="auth_log",
            host=host,
            user=sm.group("user"),
            action="sudo_command",
            outcome="success",
            category="privilege",
            process="sudo",
            command_line=sm.group("cmd").strip(),
            message=msg,
            raw_log=raw,
            metadata={
                "tty": sm.group("tty"),
                "pwd": sm.group("pwd").strip(),
                "target_user": sm.group("target_user"),
            },
        )

    if proc.lower() == "sudo" and (sm := _SUDO_FAIL.search(msg)):
        return NormalizedEvent(
            timestamp=ts,
            source_type="auth_log",
            host=host,
            user=sm.group("user"),
            action="sudo_auth_failure",
            outcome="failure",
            category="privilege",
            process="sudo",
            message=msg,
            raw_log=raw,
            metadata={"attempts": int(sm.group("attempts"))},
        )

    if sm := _USERADD.search(msg):
        return NormalizedEvent(
            timestamp=ts,
            source_type="auth_log",
            host=host,
            user=sm.group("user"),
            action="user_created",
            outcome="success",
            category="account",
            process=proc,
            message=msg,
            raw_log=raw,
            metadata={"uid": int(sm.group("uid"))},
        )

    if sm := _USERMOD_SUDO.search(msg):
        return NormalizedEvent(
            timestamp=ts,
            source_type="auth_log",
            host=host,
            user=sm.group("user"),
            action="group_privilege_added",
            outcome="success",
            category="privilege",
            process=proc,
            message=msg,
            raw_log=raw,
            metadata={"group": sm.group("group")},
        )

    return NormalizedEvent(
        timestamp=ts,
        source_type="auth_log",
        host=host,
        action="system_auth_event",
        outcome="info",
        category="authentication",
        process=proc,
        message=msg,
        raw_log=raw,
    )
