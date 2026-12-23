
import asyncio
import zipfile
from pathlib import Path

import pytest

from adapters.adapter1.upload import FileUploadHandler
from adapters.adapter1.sast import SASTAdapter


def test_valid_zip_is_extracted_and_parsed(tmp_path):
    archive = tmp_path / "project.zip"

    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("project/main.py", "print('hello')")
        zf.writestr("project/README.md", "test")

    handler = FileUploadHandler()

    try:
        root, tree = handler.prepare(archive)

        assert root.exists()
        assert (root / "project" / "main.py").is_file()
        assert tree["children"]["project"]["children"]["main.py"] == {
            "type": "file"
        }
    finally:
        handler.cleanup()

    assert handler.root is None


def test_path_traversal_zip_is_rejected(tmp_path):
    archive = tmp_path / "malicious.zip"
    outside = tmp_path / "escape.txt"

    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("../escape.txt", "malicious")

    handler = FileUploadHandler()

    with pytest.raises(ValueError, match="Unsafe archive path"):
        handler.prepare(archive)

    assert not outside.exists()
    assert handler.root is None


def test_valid_folder_is_copied_and_parsed(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    (source / "main.py").write_text("print('hello')", encoding="utf-8")

    handler = FileUploadHandler()

    try:
        root, tree = handler.prepare(source)

        assert root.exists()
        assert (root / "main.py").is_file()
        assert tree["children"]["main.py"] == {"type": "file"}
    finally:
        handler.cleanup()

    assert handler.root is None


def test_folder_depth_limit_is_enforced(tmp_path):
    source = tmp_path / "source"
    deep = source / "a" / "b" / "c"
    deep.mkdir(parents=True)
    (deep / "main.py").write_text("print('test')", encoding="utf-8")

    handler = FileUploadHandler(max_depth=2)

    with pytest.raises(ValueError, match="Directory depth limit exceeded"):
        handler.prepare(source)

    assert handler.root is None


def test_file_count_limit_is_enforced(tmp_path):
    source = tmp_path / "source"
    source.mkdir()

    (source / "one.py").write_text("1", encoding="utf-8")
    (source / "two.py").write_text("2", encoding="utf-8")

    handler = FileUploadHandler(max_files=1)

    with pytest.raises(ValueError, match="File count limit exceeded"):
        handler.prepare(source)

    assert handler.root is None


def test_cleanup_removes_temporary_workspace(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    (source / "main.py").write_text("test", encoding="utf-8")

    handler = FileUploadHandler()
    root, _ = handler.prepare(source)

    assert root.exists()

    handler.cleanup()

    assert not root.exists()
    assert handler.root is None


def test_upload_handler_integrates_with_sast(tmp_path):
    source = tmp_path / "source"
    source.mkdir()

    (source / "main.php").write_text(
        "<?php eval($_GET['cmd']); ?>",
        encoding="utf-8",
    )

    handler = FileUploadHandler()
    scanner = SASTAdapter()

    try:
        root, tree = handler.prepare(source)

        assert tree["children"]["main.php"] == {"type": "file"}

        try:
            scanner._get_semgrep_command()
        except RuntimeError:
            pytest.skip("Semgrep is not installed.")

        findings = asyncio.run(scanner.scan(str(root)))

        assert isinstance(findings, list)

    finally:
        handler.cleanup()

    assert handler.root is None
    assert not root.exists()
