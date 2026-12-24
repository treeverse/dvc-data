import json
from typing import Any

try:
    import meteorjson  # type: ignore[import-not-found]
except ImportError:

    def loads(data: str) -> Any:
        return json.loads(data)

    def dumps(data: Any) -> str:
        return json.dumps(data)
else:

    def loads(data: str) -> Any:
        return meteorjson.loads(data)

    def dumps(data: Any) -> str:
        return meteorjson.dumps(data).decode("utf8")


__all__ = ["dumps", "loads"]
