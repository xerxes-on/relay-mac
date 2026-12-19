"""Private local state shared between the approval service and MCP proxy."""

import fcntl
import json
import os
import stat
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

DIRECTORY = Path.home() / "Library/Application Support/Relay Mac"


@contextmanager
def locked() -> Iterator[Path]:
    DIRECTORY.mkdir(mode=0o700, parents=True, exist_ok=True)
    properties = DIRECTORY.lstat()
    if not stat.S_ISDIR(properties.st_mode) or properties.st_uid != os.getuid() or properties.st_mode & 0o077:
        raise PermissionError("Relay Mac state must be an owner-only directory.")
    fd = os.open(DIRECTORY / "lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "r+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield DIRECTORY / "handoff.json"


def read_state(path: Path) -> dict[str, str] | None:
    try:
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW)) as source:
            return json.load(source)
    except FileNotFoundError:
        return None


def save_state(path: Path, state: dict[str, Any]) -> None:
    descriptor, name = tempfile.mkstemp(dir=path.parent)
    temporary = Path(name)
    try:
        with os.fdopen(descriptor, "w") as output:
            json.dump(state, output)
            output.flush()
            os.fsync(output.fileno())
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)
