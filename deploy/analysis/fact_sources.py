# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 alibaba/open-code-review Contributors

"""Match the immutable exporter's bounds, even for a standalone scanner."""

from pathlib import Path
from stat import S_ISREG

MAX_FILES = 10000
MAX_FILE_BYTES = 4 << 20
MAX_TOTAL_BYTES = 128 << 20


def files_for(root: Path, extensions: tuple[str, ...]):
    if root.is_symlink() or not root.is_dir():
        raise ValueError("Invalid source root")
    files = set()
    for file in root.rglob("*"):
        if file.suffix not in extensions or file.is_dir():
            continue
        path = file.relative_to(root)
        if not S_ISREG(file.lstat().st_mode):
            raise ValueError(f"Non-regular source: {path}")
        files.add(path)
        if len(files) > MAX_FILES:
            raise ValueError("Export file limit exceeded")
    return files


def sources(root, files):
    total = 0
    for path in sorted(files):
        with (root / path).open("rb") as stream:
            source = stream.read(MAX_FILE_BYTES + 1)
        total += len(source)
        if len(source) > MAX_FILE_BYTES or total > MAX_TOTAL_BYTES:
            raise ValueError(f"Export byte limit exceeded in {path}")
        try:
            source.decode("utf-8")
        except UnicodeError as error:
            raise ValueError(f"Invalid UTF-8 in {path}") from error
        yield path, source
