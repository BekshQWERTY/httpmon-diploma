"""Сигнатуры для правил R4 (URI) и R5 (User-Agent).

Перед проверкой URI:
1. декодируется до двух раз (против двойного кодирования %2527);
2. обрезается до MAX_INSPECT символов — проверка не может стать дорогой для длинных строк;
3. приводится к нижнему регистру;
4. SQL-комментарии /*…*/ заменяются пробелом, пробелы схлопываются — так ловится
   обход вида UNION/**/SELECT.

Все шаблоны составлены без вложенных неоднозначных повторов, чтобы исключить ReDoS
(катастрофический перебор в движке регулярных выражений): URI формирует атакующий.
"""
import re
from urllib.parse import unquote_plus

MAX_INSPECT = 4096
MAX_UA = 1024

CATEGORY_NAMES = {
    "sqli": "SQL-инъекция",
    "traversal": "обход каталогов",
    "xss": "XSS",
    "cmd": "внедрение команд",
    "jndi": "JNDI-инъекция (Log4Shell)",
    "sensitive": "поиск служебных файлов",
}
CATEGORIES = tuple(CATEGORY_NAMES)

# Категории, совпадение с которыми само по себе не говорит о попытке эксплуатации
LOW_IMPACT = {"sensitive"}

# Классическое линейное выражение для комментария C/SQL: без вложенного ленивого повтора
_SQL_COMMENT = re.compile(r"/\*[^*]*\*+(?:[^/*][^*]*\*+)*/")
_SPACES = re.compile(r"\s+")

_PATTERNS: dict[str, list[str]] = {
    "sqli": [
        r"\bunion (?:all )?select\b",
        r"' ?(?:or|and) ['\w]+ ?(?:=|like)",
        r"\bor \d+ ?= ?\d+",
        r"\b(?:sleep|benchmark|pg_sleep) ?\(",
        r"waitfor delay",
        r"information_schema",
        r"; ?(?:drop|insert|update|delete|truncate) ",
    ],
    "traversal": [r"\.\./", r"\.\.\\", r"/etc/(?:passwd|shadow|hosts)\b", r"c:\\windows", r"\bboot\.ini\b"],
    "xss": [
        r"< ?script",
        r"javascript ?:",
        r"\bon(?:error|load|mouseover|focus) ?=",
        r"document\.cookie",
    ],
    "cmd": [r"[;|`] ?(?:cat|ls|id|whoami|uname|wget|curl|nc|bash|sh)\b", r"\$\( ?\w"],
    "jndi": [r"\$\{ ?jndi ?:"],
    "sensitive": [
        r"/\.(?:env|git|svn|hg|ds_store|htaccess|htpasswd)(?:/|$|\?)",
        r"/wp-config\.php",
        r"\.(?:bak|old|orig|backup|swp|sql)(?:\?|$)",
        r"/phpinfo\.php",
        r"/server-status\b",
    ],
}
SIGNATURES: dict[str, list[re.Pattern[str]]] = {
    cat: [re.compile(p) for p in patterns] for cat, patterns in _PATTERNS.items()
}


def normalize_uri(uri: str | None) -> str:
    text = (uri or "")[: MAX_INSPECT * 3]  # с запасом на %XX, которые при декодировании сокращаются втрое
    for _ in range(2):
        decoded = unquote_plus(text)
        if decoded == text:
            break
        text = decoded
    text = text[:MAX_INSPECT].lower()
    text = _SQL_COMMENT.sub(" ", text)
    return _SPACES.sub(" ", text)


def match_uri(uri: str | None, categories: list[str] | tuple[str, ...] = CATEGORIES) -> list[tuple[str, str]]:
    """Список (категория, найденный фрагмент) для нормализованного URI."""
    text = normalize_uri(uri)
    if not text:
        return []
    hits = []
    for cat in categories:
        for pattern in SIGNATURES.get(cat, []):
            found = pattern.search(text)
            if found:
                hits.append((cat, found.group(0)))
                break
    return hits


def match_user_agent(ua: str | None, scanners: list[str], clients: list[str], flag_empty: bool) -> tuple[str, str] | None:
    """(«scanner» | «client» | «empty», совпавшее имя) или None."""
    text = (ua or "")[:MAX_UA].strip().lower()
    if not text or text == "-":
        return ("empty", "пустой User-Agent") if flag_empty else None
    for name in scanners:
        if name and name in text:
            return "scanner", name
    for name in clients:
        if name and text.startswith(name):
            return "client", name.rstrip("/")
    return None
