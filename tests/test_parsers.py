"""Unit tests for all log parsers (Linux auth, Nginx, Zeek, Wazuh, generic JSON)."""

from engine.parsers import parse_record


def test_parse_linux_ssh_failed():
    line = "Dec 25 10:15:01 prod-ssh-01 sshd[2410]: Failed password for root from 192.168.1.45 port 50120 ssh2"
    evt = parse_record(line)
    assert evt is not None
    assert evt.source_type == "linux_auth"
    assert evt.action == "ssh_login_failed"
    assert evt.outcome == "failure"
    assert evt.user == "root"
    assert evt.src_ip == "192.168.1.45"
    assert evt.dst_port == 22


def test_parse_linux_sudo():
    line = "Dec 25 10:15:52 prod-ssh-01 sudo:  deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/bin/bash -c 'id'"
    evt = parse_record(line)
    assert evt is not None
    assert evt.event_type == "privilege_escalation"
    assert evt.user == "deploy"
    assert "/bin/bash" in (evt.command_line or "")


def test_parse_web_access_decodes_url():
    line = '185.220.101.15 - - [25/Dec/2026:10:21:11 +0000] "GET /api/users?id=1%20UNION%20SELECT%201 HTTP/1.1" 500 512 "-" "sqlmap/1.8"'
    evt = parse_record(line)
    assert evt is not None
    assert evt.source_type == "web_access"
    assert evt.http_status == 500
    assert "UNION SELECT" in (evt.url or "")


def test_parse_zeek_conn_and_dns():
    conn = parse_record('{"ts": 1766658001.0, "uid": "C1", "id.orig_h": "203.0.113.77", "id.orig_p": 44000, "id.resp_h": "10.0.1.10", "id.resp_p": 443, "proto": "tcp", "conn_state": "S0"}')
    assert conn is not None and conn.source_type == "zeek" and conn.event_type == "network_connection"
    dns = parse_record('{"ts": 1766658002.0, "uid": "D1", "id.orig_h": "10.0.0.25", "id.resp_h": "8.8.8.8", "proto": "udp", "query": "example.org", "qtype_name": "A", "rcode_name": "NOERROR"}')
    assert dns is not None and dns.source_type == "zeek" and dns.domain == "example.org"


def test_parse_wazuh_alert():
    raw = '{"timestamp":"2026-12-25T10:30:00Z","rule":{"id":"100201","level":12,"description":"C2 Beacon","groups":["malware"]},"agent":{"id":"007","name":"srv-01","ip":"10.0.0.5"},"data":{"srcip":"10.0.0.5","dstip":"198.51.100.42"}}'
    evt = parse_record(raw)
    assert evt is not None
    assert evt.source_type == "wazuh"
    assert "malware" in evt.tags
    assert evt.dst_ip == "198.51.100.42"
