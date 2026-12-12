import json
from typing import Any


def loads(data: str) -> Any:
    return json.loads(data)


def dumps(data: Any) -> str:
    return json.dumps(data)


__all__ = ["dumps", "loads"]
