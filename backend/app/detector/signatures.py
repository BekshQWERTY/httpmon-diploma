"""Сигнатуры для правил R4 (URI) и R5 (User-Agent).

Перед проверкой URI декодируется (до двух раз, против двойного кодирования %2527)
и приводится к нижнему регистру. Для каждой категории возвращается первое совпадение.
"""
import re
from urllib.parse import unquote_plus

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

_PATTERNS: dict[str, list[str]] = {
    "sqli": [
        r"union(\s|/\*.*?\*/)+(all\s+)?select",
        r"'\s*(or|and)\s+['\w]+\s*(=|like)",
        r"\bor\s+\d+\s*=\s*\d+",
        r"\b(sleep|benchmark|pg_sleep)\s*\(",
        r"waitfor\s+delay",
        r"information_schema",
        r";\s*(drop|insert|update|delete|truncate)\s",
    ],
    "traversal": [r"\.\./", r"\.\.\\", r"/etc/(passwd|shadow|hosts)\b", r"c:\\windows", r"\bboot\.ini\b"],
    "xss": [
        r"<\s*script",
        r"javascript\s*:",
        r"\bon(error|load|mouseover|focus)\s*=",
        r"document\.cookie",
    ],
    "cmd": [r"[;|`]\s*(cat|ls|id|whoami|uname|wget|curl|nc|bash|sh)\b", r"\$\(\s*\w+"],
    "jndi": [r"\$\{\s*jndi\s*:"],
    "sensitive": [
        r"/\.(env|git|svn|hg|ds_store|htaccess|htpasswd)(/|$|\?)",
        r"/wp-config\.php",
        r"\.(bak|old|orig|backup|swp|sql)(\?|$)",
        r"/phpinfo\.php",
        r"/server-status\b",
    ],
}
SIGNATURES: dict[str, list[re.Pattern[str]]] = {
    cat: [re.compile(p) for p in patterns] for cat, patterns in _PATTERNS.items()
}


def normalize_uri(uri: str | None) -> str:
    text = uri or ""
    for _ in range(2):
        decoded = unquote_plus(text)
        if decoded == text:
            break
        text = decoded
    return text.lower()


def match_uri(uri: str | None, categories: list[str] | tuple[str, ...] = CATEGORIES) -> list[tuple[str, str]]:
    """Список (категория, найденный фрагмент) для декодированного URI."""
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
    text = (ua or "").strip().lower()
    if not text or text == "-":
        return ("empty", "пустой User-Agent") if flag_empty else None
    for name in scanners:
        if name and name in text:
            return "scanner", name
    for name in clients:
        if name and text.startswith(name):
            return "client", name.rstrip("/")
    return None
