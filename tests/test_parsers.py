"""Unit tests for all log parsers and auto-detection."""

from vigil.parsers import (
    parse_access_log,
    parse_auth_log,
    parse_endpoint_json,
    parse_log_line,
    parse_zeek_conn,
)


def test_auth_log_ssh_failed_and_accepted() -> None:
    failed = "2026-12-25T10:20:01Z bastion-01 sshd[2010]: Failed password for invalid user oracle from 198.51.100.44 port 51001 ssh2"
    ev = parse_auth_log(failed)
    assert ev is not None
    assert ev.source_type == "auth_log"
    assert ev.host == "bastion-01"
    assert ev.src_ip == "198.51.100.44"
    assert ev.user == "oracle"
    assert ev.action == "ssh_login"
    assert ev.outcome == "failure"
    assert ev.metadata["invalid_user"] is True

    accepted = "Dec 25 10:20:40 prod-web-01 sshd[2020]: Accepted publickey for admin from 10.0.10.4 port 51010 ssh2"
    ev2 = parse_auth_log(accepted)
    assert ev2 is not None
    assert ev2.outcome == "success"
    assert ev2.user == "admin"


def test_auth_log_sudo_command() -> None:
    line = "2026-12-25T10:21:05Z bastion-01 sudo[2044]: admin : TTY=pts/0 ; PWD=/home/admin ; USER=root ; COMMAND=/bin/bash -c 'id'"
    ev = parse_auth_log(line)
    assert ev is not None
    assert ev.action == "sudo_command"
    assert ev.command_line == "/bin/bash -c 'id'"
    assert ev.metadata["target_user"] == "root"


def test_access_log_double_url_decoding() -> None:
    line = '203.0.113.77 - - [25/Dec/2026:10:22:21 +0000] "GET /items?q=1%2520UNION%2520SELECT%2520* HTTP/1.1" 200 1234 "-" "sqlmap/1.8"'
    ev = parse_access_log(line)
    assert ev is not None
    assert ev.source_type == "access_log"
    assert ev.src_ip == "203.0.113.77"
    assert ev.http_status == 200
    assert "UNION SELECT" in (ev.http_path or "")


def test_endpoint_json_sysmon_style_aliases() -> None:
    line = '{"EventTime":"2026-12-25T11:00:00Z","ComputerName":"WKST-01","User":"CORP\\\\alice","Image":"powershell.exe","CommandLine":"powershell -enc ABC","Hashes":"MD5=123,SHA256=DEADBEEF"}'
    ev = parse_endpoint_json(line)
    assert ev is not None
    assert ev.host == "WKST-01"
    assert ev.process == "powershell.exe"
    assert ev.command_line == "powershell -enc ABC"
    assert ev.file_hash == "deadbeef"


def test_zeek_conn_tsv_and_json() -> None:
    tsv = "1766658301.000\tCS001\t198.51.100.202\t55001\t10.0.1.14\t22\ttcp\t-\t0.00\t0\t0\tS0"
    fields = ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto", "service", "duration", "orig_bytes", "resp_bytes", "conn_state"]
    ev = parse_zeek_conn(tsv, fields=fields)
    assert ev is not None
    assert ev.source_type == "zeek_conn"
    assert ev.dst_port == 22
    assert ev.outcome == "failure"
    assert ev.metadata["conn_state"] == "S0"

    js = '{"ts":1766658400,"id.orig_h":"172.16.5.19","id.resp_h":"192.0.2.99","id.resp_p":4444,"proto":"tcp","conn_state":"SF","orig_bytes":500,"resp_bytes":100}'
    ev2 = parse_log_line(js, "auto")
    assert ev2 is not None
    assert ev2.source_type == "zeek_conn"
    assert ev2.dst_ip == "192.0.2.99"


def test_malformed_and_comment_lines_return_none() -> None:
    assert parse_log_line("", "auto") is None
    assert parse_log_line("#fields ts uid", "auto") is None
    assert parse_log_line("not a valid log line at all", "auto") is None
    assert parse_log_line("{broken json", "auto") is None
