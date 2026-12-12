import json
from typing import Any


def loads(data: str) -> Any:
    return json.loads(data)


def dumps(data: Any) -> str:
    # Compact separators and unescaped UTF-8 match orjson's output format
    # (and are measurably faster than the stdlib defaults).
    return json.dumps(data, ensure_ascii=False, separators=(",", ":"))


__all__ = ["dumps", "loads"]
