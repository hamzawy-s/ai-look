"""Hardened source-archive and directory ingestion handler for Adapter 1.

Prepares isolated, bounded, temporary workspaces for static analysis without
executing any target code and without trusting archive metadata or paths.

Security guarantees:
- Two-phase ZIP validation (metadata inspection BEFORE any extraction)
- Streaming extraction in fixed chunks with cumulative byte enforcement across
  ALL entries (catches spoofed ZIP headers)
- Rejects path traversal (POSIX & Windows), absolute paths, drive letters, UNC
  paths, NUL/control characters, Windows reserved device names, and NTFS
  alternate data streams (ADS)
- Rejects symlinks, special files (FIFO/char/block/socket), and encrypted entries
- Rejects duplicate paths, case-insensitive duplicates, and file/directory conflicts
- Enforces file count, per-file size, cumulative size, directory depth, and
  compression-ratio limits
- Unique per-invocation workspace directory (safe for concurrent callers)
- Deterministic cleanup on both success and failure plus context-manager support
- Stable repo-relative POSIX paths returned to callers
"""
from __future__ import annotations

import os
import re
import shutil
import stat
import tempfile
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

WINDOWS_RESERVED_NAMES = frozenset({
    "con", "prn", "aux", "nul",
    *(f"com{i}" for i in range(1, 10)),
    *(f"lpt{i}" for i in range(1, 10)),
})

_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:")
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")

_S_IFMT = 0o170000
_S_IFLNK = 0o120000
_S_IFIFO = 0o010000
_S_IFCHR = 0o020000
_S_IFBLK = 0o060000
_S_IFSOCK = 0o140000
_SPECIAL_FILE_MODES = frozenset({_S_IFIFO, _S_IFCHR, _S_IFBLK, _S_IFSOCK})


class UploadValidationError(ValueError):
    """Raised when an archive or source directory violates ingestion safety policy."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class UploadLimits:
    """Bounded resource limits enforced during ingestion."""

    max_files: int = 5000
    max_file_bytes: int = 10 * 1024 * 1024
    max_total_bytes: int = 100 * 1024 * 1024
    max_depth: int = 16
    max_compression_ratio: float = 100.0
    chunk_size: int = 65536


@dataclass
class PreparedWorkspace:
    """Isolated temporary workspace containing sanitized, normalized source files."""

    workspace_dir: Path
    source_root: Path
    files: Tuple[str, ...]
    file_tree: Dict[str, object]
    total_bytes: int
    file_count: int
    source_kind: str
    _cleaned: bool = field(default=False, repr=False)

    def cleanup(self) -> None:
        """Idempotently remove the temporary workspace directory."""
        if not self._cleaned:
            self._cleaned = True
            shutil.rmtree(self.workspace_dir, ignore_errors=True)

    def __enter__(self) -> "PreparedWorkspace":
        return self

    def __exit__(self, _exc_type, _exc, _tb) -> None:
        self.cleanup()


def _normalize_and_validate_relpath(raw_name: str, *, max_depth: int) -> Tuple[str, bool]:
    """Validate an archive/source entry path and return ``(normalized_posix, is_dir)``.

    Raises ``UploadValidationError`` on traversal, absolute/drive/UNC paths,
    control characters, Windows reserved device names, ADS syntax, or depth overflow.
    """
    if not raw_name:
        raise UploadValidationError("INVALID_ARCHIVE", "Empty entry path is not permitted.")
    if _CONTROL_CHAR_RE.search(raw_name):
        raise UploadValidationError("PATH_TRAVERSAL", f"Control character in path: {raw_name!r}")

    is_dir = raw_name.endswith("/") or raw_name.endswith("\\")
    # Reject absolute POSIX paths, UNC paths, and Windows drive prefixes BEFORE normalizing
    if raw_name.startswith(("/", "\\")):
        raise UploadValidationError("ABSOLUTE_PATH", f"Absolute path rejected: {raw_name!r}")
    if _DRIVE_PREFIX_RE.match(raw_name):
        raise UploadValidationError("ABSOLUTE_PATH", f"Windows drive path rejected: {raw_name!r}")

    # Convert Windows backslashes to POSIX separators for uniform segment checks
    unified = raw_name.replace("\\", "/")
    if unified.startswith("//"):
        raise UploadValidationError("ABSOLUTE_PATH", f"UNC path rejected: {raw_name!r}")

    raw_parts = unified.split("/")
    parts: List[str] = []
    for idx, seg in enumerate(raw_parts):
        if seg == "":
            # Allow trailing slash for directories and collapse redundant inner slashes only for trailing
            if idx == len(raw_parts) - 1 and is_dir:
                continue
            continue
        if seg == ".":
            continue
        if seg == "..":
            raise UploadValidationError("PATH_TRAVERSAL", f"Path traversal rejected: {raw_name!r}")
        if ":" in seg:
            raise UploadValidationError(
                "ALTERNATE_DATA_STREAM",
                f"Alternate data stream or colon syntax rejected: {raw_name!r}",
            )
        if seg.endswith((" ", ".")):
            raise UploadValidationError(
                "WINDOWS_RESERVED_NAME",
                f"Trailing dot or space in path segment rejected: {raw_name!r}",
            )
        stem = seg.split(".", 1)[0].lower()
        if stem in WINDOWS_RESERVED_NAMES:
            raise UploadValidationError(
                "WINDOWS_RESERVED_NAME",
                f"Windows reserved device name rejected: {raw_name!r}",
            )
        parts.append(seg)

    if not parts:
        return "", True

    if len(parts) > max_depth:
        raise UploadValidationError(
            "DEPTH_EXCEEDED",
            f"Path depth {len(parts)} exceeds limit {max_depth}: {raw_name!r}",
        )
    return "/".join(parts), is_dir


def generate_file_tree(rel_paths: Iterable[str]) -> Dict[str, object]:
    """Build a deterministic nested dict representing relative POSIX file paths."""
    tree: Dict[str, object] = {}
    for rel in sorted(rel_paths):
        parts = rel.split("/")
        node: Dict[str, object] = tree
        for seg in parts[:-1]:
            existing = node.setdefault(seg, {})
            if isinstance(existing, dict):
                node = existing
        node[parts[-1]] = "file"
    return tree


def _check_path_conflicts(
    entries: Sequence[Tuple[str, bool]],
) -> None:
    """Reject exact duplicates, case-insensitive duplicates, and file/dir conflicts."""
    seen_files_lower: set[str] = set()
    seen_dirs_lower: set[str] = set()
    seen_exact: set[str] = set()

    for rel, is_dir in entries:
        if not rel:
            continue
        if not is_dir:
            if rel in seen_exact:
                raise UploadValidationError("DUPLICATE_PATH", f"Duplicate file path: {rel!r}")
            low = rel.lower()
            if low in seen_files_lower:
                raise UploadValidationError(
                    "DUPLICATE_PATH",
                    f"Case-insensitive duplicate file path: {rel!r}",
                )
            if low in seen_dirs_lower:
                raise UploadValidationError(
                    "PATH_CONFLICT",
                    f"File conflicts with directory path: {rel!r}",
                )
            seen_exact.add(rel)
            seen_files_lower.add(low)
            parts = rel.split("/")
            for i in range(1, len(parts)):
                anc = "/".join(parts[:i]).lower()
                if anc in seen_files_lower:
                    raise UploadValidationError(
                        "PATH_CONFLICT",
                        f"Directory ancestor conflicts with existing file: {anc!r}",
                    )
                seen_dirs_lower.add(anc)
        else:
            low = rel.lower()
            if low in seen_files_lower:
                raise UploadValidationError(
                    "PATH_CONFLICT",
                    f"Directory conflicts with existing file path: {rel!r}",
                )
            seen_dirs_lower.add(low)
            parts = rel.split("/")
            for i in range(1, len(parts)):
                anc = "/".join(parts[:i]).lower()
                if anc in seen_files_lower:
                    raise UploadValidationError(
                        "PATH_CONFLICT",
                        f"Directory ancestor conflicts with existing file: {anc!r}",
                    )
                seen_dirs_lower.add(anc)


class FileUploadHandler:
    """Safely prepares isolated source workspaces from ZIP archives or directories."""

    def __init__(
        self,
        limits: Optional[UploadLimits] = None,
        *,
        temp_root: Optional[str | Path] = None,
    ) -> None:
        self.limits = limits or UploadLimits()
        self.temp_root = Path(temp_root).resolve() if temp_root is not None else None
        if self.temp_root is not None:
            self.temp_root.mkdir(parents=True, exist_ok=True)
        self._active_workspaces: List[PreparedWorkspace] = []

    def __enter__(self) -> "FileUploadHandler":
        return self

    def __exit__(self, _exc_type, _exc, _tb) -> None:
        self.cleanup_all()

    def cleanup_all(self) -> None:
        """Clean up every workspace created by this handler instance."""
        while self._active_workspaces:
            ws = self._active_workspaces.pop()
            ws.cleanup()

    def _new_workspace_dir(self) -> Path:
        base = str(self.temp_root) if self.temp_root is not None else None
        return Path(tempfile.mkdtemp(prefix="ailook-a1-", dir=base)).resolve()

    def _resolve_target_inside(self, source_root: Path, rel_posix: str) -> Path:
        dest = (source_root / Path(*rel_posix.split("/"))).resolve()
        try:
            dest.relative_to(source_root)
        except ValueError as exc:
            raise UploadValidationError(
                "PATH_TRAVERSAL",
                f"Resolved extraction path escaped workspace: {rel_posix!r}",
            ) from exc
        return dest

    def prepare_zip(self, zip_path: str | Path) -> PreparedWorkspace:
        """Validate and stream-extract a ZIP archive into a new isolated workspace."""
        zp = Path(zip_path)
        if not zp.is_file():
            raise UploadValidationError("SOURCE_NOT_FOUND", f"Archive not found: {zip_path}")

        try:
            zf = zipfile.ZipFile(zp, mode="r")
        except (zipfile.BadZipFile, OSError) as exc:
            raise UploadValidationError("INVALID_ARCHIVE", f"Invalid ZIP archive: {exc}") from exc

        with zf:
            # Phase 1: Inspect ALL metadata entries before writing any byte to disk
            planned: List[Tuple[zipfile.ZipInfo, str, bool]] = []
            conflict_input: List[Tuple[str, bool]] = []
            file_count = 0
            declared_total = 0

            for info in zf.infolist():
                if info.flag_bits & 0x1:
                    raise UploadValidationError(
                        "ENCRYPTED_ENTRY",
                        f"Encrypted archive entry rejected: {info.filename!r}",
                    )
                mode_type = (info.external_attr >> 16) & _S_IFMT
                if mode_type == _S_IFLNK:
                    raise UploadValidationError(
                        "SYMLINK_REJECTED",
                        f"Symlink entry rejected: {info.filename!r}",
                    )
                if mode_type in _SPECIAL_FILE_MODES:
                    raise UploadValidationError(
                        "SPECIAL_FILE_REJECTED",
                        f"Special file entry rejected (mode={oct(mode_type)}): {info.filename!r}",
                    )

                rel, is_dir = _normalize_and_validate_relpath(
                    info.filename, max_depth=self.limits.max_depth
                )
                if not rel:
                    continue
                is_dir_entry = is_dir or info.is_dir()
                conflict_input.append((rel, is_dir_entry))

                if is_dir_entry:
                    planned.append((info, rel, True))
                    continue

                file_count += 1
                if file_count > self.limits.max_files:
                    raise UploadValidationError(
                        "FILE_COUNT_EXCEEDED",
                        f"Archive file count exceeds limit {self.limits.max_files}",
                    )
                if info.file_size < 0 or info.file_size > self.limits.max_file_bytes:
                    raise UploadValidationError(
                        "FILE_TOO_LARGE",
                        f"Entry {rel!r} exceeds per-file limit ({info.file_size} > {self.limits.max_file_bytes})",
                    )
                declared_total += info.file_size
                if declared_total > self.limits.max_total_bytes:
                    raise UploadValidationError(
                        "TOTAL_SIZE_EXCEEDED",
                        f"Archive total declared size exceeds limit {self.limits.max_total_bytes}",
                    )
                if info.file_size > 0:
                    if info.compress_size <= 0:
                        raise UploadValidationError(
                            "COMPRESSION_RATIO_EXCEEDED",
                            f"Invalid zero compressed size for non-empty entry: {rel!r}",
                        )
                    ratio = info.file_size / float(info.compress_size)
                    if ratio > self.limits.max_compression_ratio:
                        raise UploadValidationError(
                            "COMPRESSION_RATIO_EXCEEDED",
                            f"Entry {rel!r} compression ratio {ratio:.1f} exceeds limit {self.limits.max_compression_ratio}",
                        )
                planned.append((info, rel, False))

            _check_path_conflicts(conflict_input)

            # Phase 2: Stream-extract with real cumulative byte enforcement
            ws_dir = self._new_workspace_dir()
            source_root = ws_dir / "source"
            source_root.mkdir(parents=True, exist_ok=True)
            extracted_files: List[str] = []
            actual_total = 0

            try:
                for info, rel, is_dir_entry in planned:
                    dest = self._resolve_target_inside(source_root, rel)
                    if is_dir_entry:
                        dest.mkdir(parents=True, exist_ok=True)
                        continue
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    entry_written = 0
                    with zf.open(info, mode="r") as src_stream, dest.open("wb") as dst_stream:
                        while True:
                            chunk = src_stream.read(self.limits.chunk_size)
                            if not chunk:
                                break
                            entry_written += len(chunk)
                            actual_total += len(chunk)
                            if entry_written > self.limits.max_file_bytes:
                                raise UploadValidationError(
                                    "FILE_TOO_LARGE",
                                    f"Streamed entry {rel!r} exceeded per-file limit {self.limits.max_file_bytes}",
                                )
                            if actual_total > self.limits.max_total_bytes:
                                raise UploadValidationError(
                                    "TOTAL_SIZE_EXCEEDED",
                                    f"Cumulative streamed size exceeded limit {self.limits.max_total_bytes}",
                                )
                            if info.compress_size > 0 and (
                                entry_written / float(info.compress_size)
                            ) > self.limits.max_compression_ratio:
                                raise UploadValidationError(
                                    "COMPRESSION_RATIO_EXCEEDED",
                                    f"Streamed entry {rel!r} exceeded compression ratio limit",
                                )
                            dst_stream.write(chunk)
                    extracted_files.append(rel)
            except UploadValidationError:
                shutil.rmtree(ws_dir, ignore_errors=True)
                raise
            except (zipfile.BadZipFile, OSError) as exc:
                shutil.rmtree(ws_dir, ignore_errors=True)
                raise UploadValidationError("INVALID_ARCHIVE", f"Archive extraction failed: {exc}") from exc
            except Exception:
                shutil.rmtree(ws_dir, ignore_errors=True)
                raise

        ws = PreparedWorkspace(
            workspace_dir=ws_dir,
            source_root=source_root,
            files=tuple(sorted(extracted_files)),
            file_tree=generate_file_tree(extracted_files),
            total_bytes=actual_total,
            file_count=len(extracted_files),
            source_kind="zip",
        )
        self._active_workspaces.append(ws)
        return ws

    def prepare_directory(self, dir_path: str | Path) -> PreparedWorkspace:
        """Validate and copy a source directory into a new isolated workspace."""
        root = Path(dir_path)
        if not root.exists():
            raise UploadValidationError("SOURCE_NOT_FOUND", f"Directory not found: {dir_path}")
        if root.is_symlink() or not root.is_dir():
            raise UploadValidationError("SYMLINK_REJECTED", f"Source root must be a real directory: {dir_path}")
        root_resolved = root.resolve()

        planned: List[Tuple[Path, str]] = []
        conflict_input: List[Tuple[str, bool]] = []
        declared_total = 0

        for current, dirs, files in os.walk(root_resolved, topdown=True, followlinks=False):
            current_path = Path(current)
            kept_dirs: List[str] = []
            for dname in sorted(dirs):
                dpath = current_path / dname
                if dpath.is_symlink():
                    raise UploadValidationError(
                        "SYMLINK_REJECTED",
                        f"Symlink directory rejected: {dpath.name!r}",
                    )
                rel_raw = dpath.relative_to(root_resolved).as_posix() + "/"
                rel, _ = _normalize_and_validate_relpath(rel_raw, max_depth=self.limits.max_depth)
                conflict_input.append((rel, True))
                kept_dirs.append(dname)
            dirs[:] = kept_dirs

            for fname in sorted(files):
                fpath = current_path / fname
                try:
                    lstat = fpath.lstat()
                except OSError as exc:
                    raise UploadValidationError("INVALID_ARCHIVE", f"Unreadable entry: {fpath.name!r}") from exc
                if stat.S_ISLNK(lstat.st_mode):
                    raise UploadValidationError("SYMLINK_REJECTED", f"Symlink file rejected: {fpath.name!r}")
                if not stat.S_ISREG(lstat.st_mode):
                    raise UploadValidationError("SPECIAL_FILE_REJECTED", f"Special file rejected: {fpath.name!r}")

                rel_raw = fpath.relative_to(root_resolved).as_posix()
                rel, _ = _normalize_and_validate_relpath(rel_raw, max_depth=self.limits.max_depth)
                conflict_input.append((rel, False))
                if len(planned) + 1 > self.limits.max_files:
                    raise UploadValidationError(
                        "FILE_COUNT_EXCEEDED",
                        f"Directory file count exceeds limit {self.limits.max_files}",
                    )
                if lstat.st_size > self.limits.max_file_bytes:
                    raise UploadValidationError(
                        "FILE_TOO_LARGE",
                        f"File {rel!r} exceeds per-file limit ({lstat.st_size} > {self.limits.max_file_bytes})",
                    )
                declared_total += lstat.st_size
                if declared_total > self.limits.max_total_bytes:
                    raise UploadValidationError(
                        "TOTAL_SIZE_EXCEEDED",
                        f"Directory total size exceeds limit {self.limits.max_total_bytes}",
                    )
                planned.append((fpath, rel))

        _check_path_conflicts(conflict_input)

        ws_dir = self._new_workspace_dir()
        source_root = ws_dir / "source"
        source_root.mkdir(parents=True, exist_ok=True)
        copied_files: List[str] = []
        actual_total = 0

        try:
            for src_file, rel in planned:
                dest = self._resolve_target_inside(source_root, rel)
                dest.parent.mkdir(parents=True, exist_ok=True)
                written = 0
                with src_file.open("rb") as sf, dest.open("wb") as df:
                    while True:
                        chunk = sf.read(self.limits.chunk_size)
                        if not chunk:
                            break
                        written += len(chunk)
                        actual_total += len(chunk)
                        if written > self.limits.max_file_bytes:
                            raise UploadValidationError("FILE_TOO_LARGE", f"File {rel!r} grew past limit")
                        if actual_total > self.limits.max_total_bytes:
                            raise UploadValidationError("TOTAL_SIZE_EXCEEDED", "Total copied size exceeded limit")
                        df.write(chunk)
                copied_files.append(rel)
        except Exception:
            shutil.rmtree(ws_dir, ignore_errors=True)
            raise

        ws = PreparedWorkspace(
            workspace_dir=ws_dir,
            source_root=source_root,
            files=tuple(sorted(copied_files)),
            file_tree=generate_file_tree(copied_files),
            total_bytes=actual_total,
            file_count=len(copied_files),
            source_kind="directory",
        )
        self._active_workspaces.append(ws)
        return ws
