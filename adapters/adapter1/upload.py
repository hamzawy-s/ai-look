
from pathlib import Path, PureWindowsPath
import os
import shutil
import stat
import tempfile
import zipfile


class FileUploadHandler:
    """Safely prepare ZIP archives or source folders for SAST scanning."""

    def __init__(
        self,
        max_archive_bytes=50 * 1024 * 1024,
        max_file_bytes=50 * 1024 * 1024,
        max_total_bytes=200 * 1024 * 1024,
        max_files=5000,
        max_compression_ratio=100,
        max_depth=20,
    ):
        self.max_archive_bytes = max_archive_bytes
        self.max_file_bytes = max_file_bytes
        self.max_total_bytes = max_total_bytes
        self.max_files = max_files
        self.max_compression_ratio = max_compression_ratio
        self.max_depth = max_depth
        self._temp_dir = None
        self.root = None

    def prepare(self, source_path):
        """Prepare a ZIP archive or folder and return (root, file_tree)."""
        if self._temp_dir is not None:
            raise RuntimeError("Clean up the previous workspace first.")

        original_source = Path(source_path).expanduser()

        if original_source.is_symlink():
            raise ValueError("Symbolic links are not allowed.")

        source = original_source.resolve()

        if not source.exists():
            raise FileNotFoundError(source)

        if not source.is_dir() and not source.is_file():
            raise ValueError("Only ZIP archives and folders are supported.")

        self._temp_dir = tempfile.TemporaryDirectory(prefix="ai-look-")
        self.root = Path(self._temp_dir.name) / "source"
        self.root.mkdir()

        try:
            if source.is_dir():
                self._copy_folder(source, self.root)

            elif zipfile.is_zipfile(source):
                if source.stat().st_size > self.max_archive_bytes:
                    raise ValueError("Archive exceeds the size limit.")

                self._extract_zip(source, self.root)

            else:
                raise ValueError("Only ZIP archives and folders are supported.")

            return self.root, self.build_file_tree(self.root)

        except Exception:
            self.cleanup()
            raise

    def _validate_name(self, name):
        """Reject unsafe archive paths before creating anything."""
        if not name or "\x00" in name:
            raise ValueError("Invalid archive path.")

        normalized = name.replace("\\", "/")

        if normalized.startswith("/") or PureWindowsPath(name).is_absolute():
            raise ValueError("Absolute paths are not allowed.")

        if PureWindowsPath(name).drive:
            raise ValueError("Drive paths are not allowed.")

        parts = normalized.rstrip("/").split("/")

        if not parts or any(part in ("", ".", "..") for part in parts):
            raise ValueError("Unsafe archive path.")

        if len(parts) > self.max_depth:
            raise ValueError("Directory depth limit exceeded.")

        return Path(*parts)

    def _extract_zip(self, archive, destination):
        total_size = 0
        file_count = 0
        seen = set()
        file_paths = set()

        with zipfile.ZipFile(archive, "r") as zf:
            entries = zf.infolist()

            # Validate all entries before extraction.
            for info in entries:
                relative = self._validate_name(info.filename)
                key = relative.as_posix().casefold()

                if key in seen:
                    raise ValueError("Duplicate archive paths are not allowed.")

                seen.add(key)

                if info.flag_bits & 0x1:
                    raise ValueError("Encrypted ZIP entries are not supported.")

                if info.compress_type not in (
                    zipfile.ZIP_STORED,
                    zipfile.ZIP_DEFLATED,
                ):
                    raise ValueError("Unsupported ZIP compression method.")

                mode = info.external_attr >> 16
                file_type = stat.S_IFMT(mode)

                if file_type == stat.S_IFLNK:
                    raise ValueError("Symbolic links are not allowed.")

                if file_type not in (0, stat.S_IFREG, stat.S_IFDIR):
                    raise ValueError("Special files are not allowed.")

                if info.file_size < 0 or info.file_size > self.max_file_bytes:
                    raise ValueError("File size limit exceeded.")

                if info.is_dir():
                    continue

                file_paths.add(key)
                file_count += 1
                total_size += info.file_size

                if file_count > self.max_files:
                    raise ValueError("File count limit exceeded.")

                if total_size > self.max_total_bytes:
                    raise ValueError("Total extracted size limit exceeded.")

                if info.file_size and info.compress_size == 0:
                    raise ValueError("Invalid compressed file size.")

                if info.compress_size:
                    ratio = info.file_size / info.compress_size

                    if ratio > self.max_compression_ratio:
                        raise ValueError("Suspicious compression ratio.")

            # Reject file/directory path conflicts.
            for key in seen:
                parts = key.split("/")

                for index in range(1, len(parts)):
                    parent = "/".join(parts[:index])

                    if parent in file_paths:
                        raise ValueError("File and directory path conflict.")

            # Extract only after validation succeeds.
            for info in entries:
                relative = self._validate_name(info.filename)
                target = destination / relative

                if not target.resolve().is_relative_to(destination.resolve()):
                    raise ValueError("Archive path escapes extraction directory.")

                if info.is_dir():
                    target.mkdir(parents=True, exist_ok=True)
                    continue

                target.parent.mkdir(parents=True, exist_ok=True)

                actual_size = 0

                with zf.open(info, "r") as source:
                    with target.open("xb") as output:
                        while True:
                            chunk = source.read(64 * 1024)

                            if not chunk:
                                break

                            actual_size += len(chunk)

                            if actual_size > self.max_file_bytes:
                                raise ValueError("Extracted file exceeds size limit.")

                            output.write(chunk)

                if actual_size != info.file_size:
                    raise ValueError("Extracted file size mismatch.")

    def _copy_folder(self, source, destination):
        total_size = 0
        file_count = 0

        def copy_directory(current, target, depth=0):
            nonlocal total_size, file_count

            for entry in os.scandir(current):
                source_path = Path(entry.path)
                target_path = target / entry.name
                entry_depth = depth + 1

                if entry_depth > self.max_depth:
                    raise ValueError("Directory depth limit exceeded.")

                if entry.is_symlink():
                    raise ValueError("Symbolic links are not allowed.")

                if entry.is_dir(follow_symlinks=False):
                    target_path.mkdir(exist_ok=True)
                    copy_directory(source_path, target_path, entry_depth)

                elif entry.is_file(follow_symlinks=False):
                    size = entry.stat(follow_symlinks=False).st_size

                    file_count += 1
                    total_size += size

                    if file_count > self.max_files:
                        raise ValueError("File count limit exceeded.")

                    if size > self.max_file_bytes:
                        raise ValueError("File size limit exceeded.")

                    if total_size > self.max_total_bytes:
                        raise ValueError("Total source size limit exceeded.")

                    with source_path.open("rb") as src:
                        with target_path.open("xb") as dst:
                            shutil.copyfileobj(src, dst, 64 * 1024)

                else:
                    raise ValueError("Special files are not allowed.")

        copy_directory(source, destination)

    @staticmethod
    def build_file_tree(root):
        """Return a nested dictionary representing the source tree."""
        root = Path(root)

        def build(directory):
            children = {}

            for item in sorted(
                directory.iterdir(),
                key=lambda path: path.name.lower(),
            ):
                if item.is_symlink():
                    raise ValueError("Symbolic links are not allowed.")

                if item.is_dir():
                    children[item.name] = {
                        "type": "directory",
                        "children": build(item),
                    }

                elif item.is_file():
                    children[item.name] = {"type": "file"}

            return children

        return {
            "type": "directory",
            "children": build(root),
        }

    def cleanup(self):
        """Remove the temporary workspace after scanning."""
        if self._temp_dir is not None:
            self._temp_dir.cleanup()
            self._temp_dir = None
            self.root = None
