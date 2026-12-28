"""Atomic replacement of local files that may contain private data."""

from __future__ import annotations

import contextlib
import errno
import os
import tempfile
from pathlib import Path


def require_single_link(info: os.stat_result) -> None:
    """Refuse a replacement that would leave another name pointing to the old file."""
    if info.st_nlink > 1:
        raise OSError(errno.EMLINK, "cannot replace a hard-linked file")


def replace_file(path: Path, data: bytes, mode: int, *, single_link: bool = False) -> None:
    """Write ``path`` whole or not at all, with ``mode``.

    With ``single_link``, check again just before replacement, after writing
    and closing the temporary file, in case a link was added during the save.
    """
    descriptor, name = tempfile.mkstemp(dir=path.parent, prefix=".privyx-")
    try:
        try:
            with os.fdopen(descriptor, "wb", closefd=False) as file:
                file.write(data)
        finally:
            os.close(descriptor)
        os.chmod(name, mode)
        if single_link:
            with contextlib.suppress(FileNotFoundError):
                require_single_link(path.stat())
        os.replace(name, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(name)
        raise
