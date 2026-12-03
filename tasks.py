"""Task/Finding data model shared by planner and workers."""
from dataclasses import dataclass, field
from typing import Any, Optional
import itertools

_counter = itertools.count(1)


@dataclass
class Task:
    type: str                  # "discover" | "fingerprint_tls" | "fingerprint_ssh"
    target: str                # host or host:port
    params: dict = field(default_factory=dict)
    id: int = field(default_factory=lambda: next(_counter))
    parent: Optional[int] = None


@dataclass
class Finding:
    task: Task
    ok: bool
    data: dict = field(default_factory=dict)
    error: Optional[str] = None
