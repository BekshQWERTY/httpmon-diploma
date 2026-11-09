from datetime import timezone

from app.ingest.zeek import parse_http_line

LINE = (
    '{"ts":1794216401.902412,"uid":"CwTq3P1xYk2LhN8sRa","id.orig_h":"172.28.0.20","id.orig_p":51544,'
    '"id.resp_h":"172.28.0.10","id.resp_p":80,"trans_depth":1,"method":"POST","host":"shop.lab",'
    '"uri":"/api/login","version":"1.1","user_agent":"Mozilla/5.0","request_body_len":54,'
    '"response_body_len":32,"status_code":401,"status_msg":"Unauthorized","tags":[]}'
)


def test_full_record():
    e = parse_http_line(LINE, "zeek-lab-01")
    assert e["ts"].tzinfo == timezone.utc and e["ts"].year == 2026
    assert (e["src_ip"], e["src_port"], e["dst_ip"], e["dst_port"]) == ("172.28.0.20", 51544, "172.28.0.10", 80)
    assert (e["method"], e["uri"], e["status_code"], e["status_msg"]) == ("POST", "/api/login", 401, "Unauthorized")
    assert e["http_version"] == "1.1" and e["request_body_len"] == 54 and e["sensor"] == "zeek-lab-01"


def test_request_without_response():
    line = '{"ts":1794216401.1,"uid":"C1","id.orig_h":"10.0.0.1","id.orig_p":1,"id.resp_h":"10.0.0.2","id.resp_p":80,"method":"GET","uri":"/"}'
    e = parse_http_line(line, "s")
    assert e["status_code"] is None and e["trans_depth"] == 1 and e["user_agent"] is None


def test_skips_comments_and_broken_lines():
    for line in ("", "   ", "#fields ts uid", "not json", "[1, 2]", '{"ts": 1}', '{"ts":"x","uid":"C"}'):
        assert parse_http_line(line, "s") is None


def test_iso_timestamp():
    line = '{"ts":"2026-11-09T09:26:41.902Z","uid":"C2","id.orig_h":"10.0.0.1","id.orig_p":1,"id.resp_h":"10.0.0.2","id.resp_p":80}'
    e = parse_http_line(line, "s")
    assert e["ts"].isoformat() == "2026-11-09T09:26:41.902000+00:00"


def test_removes_nul_and_truncates_long_values():
    line = (
        '{"ts":1794216401,"uid":"C3","id.orig_h":"10.0.0.1","id.orig_p":1,"id.resp_h":"10.0.0.2","id.resp_p":80,'
        '"host":"' + "a" * 300 + '","uri":"/x\\u0000y"}'
    )
    e = parse_http_line(line, "s")
    assert len(e["host"]) == 255 and e["uri"] == "/xy"
