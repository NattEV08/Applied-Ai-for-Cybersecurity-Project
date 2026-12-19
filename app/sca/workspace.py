"""Validate approved paths and snapshot static input into a private workspace."""

import os
import stat
from pathlib import Path

from .coverage import detect_dependency, inspect_dependency


class TargetError(ValueError):
    """A safe rejection message suitable for the scan result."""


def is_link(info: os.stat_result) -> bool:
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    )


def approved_target(target: Path, approved_root: Path) -> tuple[Path, Path]:
    if ".." in target.parts:
        raise TargetError("Parent traversal is forbidden in scan targets.")
    try:
        root = approved_root.resolve(strict=True)
        if not root.is_dir():
            raise TargetError("The approved root must be a directory.")
        absolute = target.absolute()
        # Accept the configured root's lexical spelling on hosts with aliased prefixes.
        try:
            relative = absolute.relative_to(approved_root.absolute())
        except ValueError:
            relative = absolute.relative_to(root)
        current = root
        for part in relative.parts:
            current = current / part
            info = current.lstat()
            if is_link(info) or not stat.S_ISDIR(info.st_mode):
                raise TargetError("Scan targets must be real directories within the approved root.")
        return current, root
    except (OSError, RuntimeError, ValueError) as exc:
        if isinstance(exc, TargetError):
            raise
        raise TargetError("The scan target is inaccessible or outside the approved root.") from exc


def snapshot(target: Path, destination: Path, *, max_entries: int, max_bytes: int) -> list[dict]:
    """Copy a caller-controlled staging tree. The caller must keep it stable during this operation."""
    destination.mkdir(mode=0o700)
    directories = [(target, destination)]
    entries = 0
    copied = 0
    candidates = []
    while directories:
        source, output = directories.pop()
        if is_link(source.lstat()):
            raise TargetError("Symbolic links and reparse points are forbidden in scan targets.")
        with os.scandir(source) as children:
            for child in children:
                entries += 1
                if entries > max_entries:
                    raise TargetError("The scan target exceeds the configured entry limit.")
                info = Path(child.path).lstat()
                if is_link(info):
                    raise TargetError("Symbolic links and reparse points are forbidden in scan targets.")
                if child.name.casefold() == ".git":
                    continue
                if any(char in child.name for char in ("\\", ":")) or any(ord(char) < 32 for char in child.name):
                    raise TargetError("Scan path components must use portable filenames.")
                path = output / child.name
                if stat.S_ISDIR(info.st_mode):
                    path.mkdir(mode=0o700)
                    directories.append((Path(child.path), path))
                    continue
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                    raise TargetError("Only regular, unlinked files may be scanned.")
                copied += _copy_file(Path(child.path), path, info, max_bytes - copied)
                candidate = detect_dependency(path.relative_to(destination).as_posix())
                if candidate is not None:
                    inspect_dependency(candidate, path)
                    candidates.append(candidate)
    return sorted(candidates, key=lambda row: row["path"])


def _copy_file(source: Path, destination: Path, initial: os.stat_result, limit: int) -> int:
    if initial.st_size > limit:
        raise TargetError("The scan target exceeds the configured byte limit.")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(source, flags | getattr(os, "O_BINARY", 0))
    with os.fdopen(fd, "rb") as reader:
        if _signature(initial) != _signature(os.fstat(reader.fileno())):
            raise TargetError("A source file changed during the scan snapshot.")
        written = 0
        with destination.open("xb") as writer:
            while chunk := reader.read(min(1024**2, limit - written + 1)):
                written += len(chunk)
                if written > limit:
                    raise TargetError("The scan target exceeds the configured byte limit.")
                writer.write(chunk)
        if written != initial.st_size or _signature(initial) != _signature(os.fstat(reader.fileno())):
            raise TargetError("A source file changed during the scan snapshot.")
    return written


def _signature(info: os.stat_result) -> tuple[int, ...]:
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
