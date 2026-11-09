import pytest

from app.detector.signatures import match_uri, match_user_agent, normalize_uri


@pytest.mark.parametrize(
    ("uri", "expected"),
    [
        ("/api/search?q=1%27%20UNION%20SELECT%20NULL--", {"sqli"}),
        ("/api/search?q=1' or '1'='1", {"sqli"}),
        ("/page?id=1%2520or%25201%3D1", {"sqli"}),  # двойное кодирование
        ("/static/..%2F..%2Fapp.conf", {"traversal"}),
        ("/search?q=%3Cscript%3E", {"xss"}),
        ("/.env", {"sensitive"}),
        ("/.git/config", {"sensitive"}),
        ("/backup.sql", {"sensitive"}),
        ("/?x=${jndi:ldap://example/a}", {"jndi"}),
    ],
)
def test_attack_patterns_are_found(uri, expected):
    assert {cat for cat, _ in match_uri(uri)} == expected


@pytest.mark.parametrize(
    "uri",
    [
        "/",
        "/api/products?page=2&id=5&sort=price",
        "/api/search?q=headphones&order=desc",
        "/api/search?q=color+1",
        "/blog/union-station",
        "/api/orders?status=selected",
        "/static/app.js",
        None,
    ],
)
def test_normal_requests_are_clean(uri):
    assert match_uri(uri) == []


def test_only_enabled_categories_are_checked():
    assert match_uri("/.env?q=1' or '1'='1", ["sensitive"]) == [("sensitive", "/.env?")]


def test_normalize_decodes_twice_and_lowercases():
    assert normalize_uri("/A%2527B") == "/a'b"


SCANNERS, CLIENTS = ["sqlmap", "nikto"], ["curl/", "python-requests/"]


@pytest.mark.parametrize(
    ("ua", "expected"),
    [
        ("sqlmap/1.8.11#stable (https://sqlmap.org)", ("scanner", "sqlmap")),
        ("Mozilla/5.00 (Nikto/2.5.0)", ("scanner", "nikto")),
        ("curl/8.5.0", ("client", "curl")),
        ("Mozilla/5.0 (X11; Linux x86_64) Firefox/132.0", None),
        (None, ("empty", "пустой User-Agent")),
        ("-", ("empty", "пустой User-Agent")),
    ],
)
def test_user_agent(ua, expected):
    assert match_user_agent(ua, SCANNERS, CLIENTS, flag_empty=True) == expected


def test_empty_user_agent_can_be_ignored():
    assert match_user_agent("", SCANNERS, CLIENTS, flag_empty=False) is None
