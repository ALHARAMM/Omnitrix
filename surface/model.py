"""Surface data models — the output of L1, the input to L2 hunters."""
from __future__ import annotations

from dataclasses import dataclass, field, asdict


@dataclass(frozen=True)
class Endpoint:
    url: str
    method: str = "GET"
    params: tuple[str, ...] = ()
    content_type: str = ""
    source: str = "manual"       # archive | crawl | js | openapi | form | manual

    def key(self) -> str:
        return f"{self.method} {self.url} [{','.join(sorted(self.params))}]"


@dataclass
class InjectionPoint:
    url: str
    method: str = "GET"
    param: str = ""              # "" for whole-body / header points
    location: str = "query"      # query | body | form | json | header | path
    value: str = ""
    source: str = "manual"
    suspected_classes: list[str] = field(default_factory=list)  # registry slugs
    priority: int = 1            # higher = test first

    def key(self) -> str:
        return f"{self.method} {self.url} {self.location}:{self.param}"

    def to_dict(self) -> dict:
        return asdict(self)
