"""Правила детектора: описание, значения по умолчанию, проверка и загрузка настроек."""
from copy import deepcopy
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import RuleOverride
from .signatures import CATEGORIES

SEVERITIES = ("low", "medium", "high")
SEVERITY_RANK = {name: rank for rank, name in enumerate(SEVERITIES)}


@dataclass(frozen=True)
class RuleDef:
    code: str
    name: str
    description: str
    kind: str  # threshold | signature | share | zscore
    severity: str
    params: dict[str, Any] = field(default_factory=dict)


RULES: dict[str, RuleDef] = {
    r.code: r
    for r in [
        RuleDef("R1", "Высокая частота запросов",
                "Слишком много запросов с одного IP-адреса за окно: флуд, DoS, агрессивный парсинг.",
                "threshold", "medium", {"window_seconds": 60, "threshold": 300}),
        RuleDef("R2", "Всплеск ответов 404",
                "Много обращений к несуществующим путям с одного адреса: перебор директорий и файлов.",
                "threshold", "high", {"window_seconds": 60, "threshold": 30}),
        RuleDef("R3", "Подбор пароля",
                "Серия ответов 401/403 одному адресу: подбор пароля или токена доступа.",
                "threshold", "high", {"window_seconds": 300, "threshold": 10, "statuses": [401, 403]}),
        RuleDef("R4", "Подозрительный URI",
                "В URI после URL-декодирования найдены признаки атак: SQL-инъекция, обход каталогов, XSS, "
                "внедрение команд, поиск служебных файлов.",
                "signature", "high", {"categories": list(CATEGORIES)}),
        RuleDef("R5", "Подозрительный User-Agent",
                "Запросы от инструментов сканирования (уровень правила) или нестандартных клиентов (низкий уровень).",
                "signature", "medium", {
                    "scanners": ["sqlmap", "nikto", "gobuster", "dirbuster", "dirb", "wfuzz", "ffuf", "feroxbuster",
                                 "nmap", "masscan", "zgrab", "nuclei", "acunetix", "nessus", "openvas", "w3af",
                                 "hydra", "wpscan", "whatweb"],
                    "clients": ["curl/", "wget/", "python-requests/", "python-urllib/", "go-http-client/",
                                "libwww-perl/", "okhttp/", "httpie/", "powershell/"],
                    "flag_empty": True,
                }),
        RuleDef("R6", "Всплеск ошибок сервера",
                "Доля ошибок сервера (коды 500–599) за окно выше порога: сбой или атака на приложение.",
                "share", "medium", {"window_seconds": 300, "min_share": 0.2, "min_requests": 20}),
        RuleDef("R7", "Статистическая аномалия",
                "Число запросов в минуту резко выше обычного: z-оценка относительно скользящего среднего.",
                "zscore", "medium", {"z_threshold": 3.0, "baseline_minutes": 60, "min_baseline_minutes": 30,
                                     "min_requests": 100}),
    ]
}

BOUNDS: dict[str, tuple[float, float]] = {
    "window_seconds": (10, 86400),
    "threshold": (1, 1_000_000),
    "min_share": (0.01, 1.0),
    "min_requests": (1, 1_000_000),
    "z_threshold": (1.0, 50.0),
    "baseline_minutes": (5, 1440),
    "min_baseline_minutes": (1, 1440),
}


@dataclass(frozen=True)
class RuleConfig:
    code: str
    enabled: bool
    severity: str
    params: dict[str, Any]


def validate_params(code: str, params: dict[str, Any]) -> dict[str, Any]:
    """Проверяет изменённые параметры правила; сообщения об ошибках показываются пользователю."""
    defaults = RULES[code].params
    clean: dict[str, Any] = {}
    for key, value in params.items():
        if key not in defaults:
            raise ValueError(f"у правила {code} нет параметра {key}")
        default = defaults[key]
        if isinstance(default, bool):
            if not isinstance(value, bool):
                raise ValueError(f"{key}: ожидается true или false")
        elif isinstance(default, (int, float)):
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise ValueError(f"{key}: ожидается число")
            if isinstance(default, int) and not float(value).is_integer():
                raise ValueError(f"{key}: ожидается целое число")
            value = int(value) if isinstance(default, int) else float(value)
            low, high = BOUNDS.get(key, (0, float("inf")))
            if not low <= value <= high:
                raise ValueError(f"{key}: допустимо от {low:g} до {high:g}")
        elif isinstance(default, list):
            item_type = type(default[0])
            if not isinstance(value, list) or not all(isinstance(v, item_type) and not isinstance(v, bool) for v in value):
                raise ValueError(f"{key}: ожидается список значений")
            if key == "categories" and not set(value) <= set(CATEGORIES):
                raise ValueError(f"categories: допустимы {', '.join(CATEGORIES)}")
            if key == "statuses" and not all(100 <= v <= 599 for v in value):
                raise ValueError("statuses: коды от 100 до 599")
            if item_type is str:
                value = [v.strip().lower() for v in value if v.strip()]
        clean[key] = value
    merged = {**defaults, **clean}
    if merged.get("min_baseline_minutes", 0) > merged.get("baseline_minutes", float("inf")):
        raise ValueError("min_baseline_minutes не может быть больше baseline_minutes")
    return clean


def effective(rule: RuleDef, override: RuleOverride | None) -> RuleConfig:
    params = deepcopy(rule.params)
    if override and override.params:
        params.update(override.params)
    return RuleConfig(
        code=rule.code,
        enabled=override.enabled if override and override.enabled is not None else True,
        severity=override.severity if override and override.severity else rule.severity,
        params=params,
    )


def load_rules(session: Session) -> dict[str, RuleConfig]:
    overrides = {o.code: o for o in session.scalars(select(RuleOverride))}
    return {code: effective(rule, overrides.get(code)) for code, rule in RULES.items()}
