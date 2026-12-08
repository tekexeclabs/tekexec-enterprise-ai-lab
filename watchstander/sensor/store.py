"""Root-only storage for redacted snapshots (latest snapshot only).

Only redacted bytes ever reach this module. The output directory (default
/var/lib/watchstander/fw1) must be a real directory owned by the current user with no group
or world permissions (0700); otherwise nothing is written. Each file is written to a
temporary file in the same directory (O_EXCL, O_NOFOLLOW, mode 0600), fsynced, then renamed
over the old file, so a reader never sees a half-written file.
"""

from __future__ import annotations

import os
import stat
from collections.abc import Mapping
from pathlib import Path

from .common import CollectorError

TMP_PREFIX = ".tmp-"


def check_output_dir(path: Path) -> None:
    try:
        st = os.lstat(path)
    except FileNotFoundError as exc:
        raise CollectorError("output-dir-missing") from exc
    if not stat.S_ISDIR(st.st_mode):
        raise CollectorError("output-dir-not-dir")
    if st.st_uid != os.geteuid():
        raise CollectorError("output-dir-owner")
    if st.st_mode & 0o077:
        raise CollectorError("output-dir-perms")


def write_snapshot(path: Path, files: Mapping[str, bytes]) -> None:
    """Write each file atomically. Names are plain file names; the last one should be the
    manifest, so the manifest only appears once the data files are in place."""
    check_output_dir(path)
    for stale in path.glob(f"{TMP_PREFIX}*"):
        stale.unlink()
    for name, data in files.items():
        if "/" in name or name.startswith(".") or not name:
            raise CollectorError("output-name")
        tmp = path / f"{TMP_PREFIX}{name}"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, path / name)
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise
