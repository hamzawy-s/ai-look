"""Comprehensive zero-skip security & lifecycle tests for Adapter 1 FileUploadHandler."""
from __future__ import annotations

import io
import os
import stat
import struct
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

import pytest

from adapters.adapter1.upload import (
    FileUploadHandler,
    UploadLimits,
    UploadValidationError,
    generate_file_tree,
)


def _make_zip(path: Path, entries: list[tuple[str, bytes | str, dict | None]]) -> Path:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data, meta in entries:
            info = zipfile.ZipInfo(name)
            info.compress_type = zipfile.ZIP_DEFLATED
            if meta:
                if "flag_bits" in meta:
                    info.flag_bits = meta["flag_bits"]
                if "mode" in meta:
                    info.external_attr = meta["mode"] << 16
            payload = data.encode("utf-8") if isinstance(data, str) else data
            zf.writestr(info, payload)
    return path


def test_valid_zip_and_context_manager_cleanup(tmp_path: Path):
    zp = _make_zip(tmp_path / "ok.zip", [
        ("src/app.py", "print('hello')\n", None),
        ("src/utils/helper.py", "def f(): return 1\n", None),
        ("requirements.txt", "flask==3.0.0\n", None),
    ])
    temp_root = tmp_path / "ws_root"
    with FileUploadHandler(temp_root=temp_root) as handler:
        with handler.prepare_zip(zp) as ws:
            ws_dir = ws.workspace_dir
            assert ws_dir.is_dir()
            assert ws.file_count == 3
            assert ws.files == ("requirements.txt", "src/app.py", "src/utils/helper.py")
            assert ws.source_kind == "zip"
            assert (ws.source_root / "src" / "app.py").is_file()
            assert "src" in ws.file_tree
        assert not ws_dir.exists()


def test_valid_source_folder(tmp_path: Path):
    src = tmp_path / "proj"
    (src / "pkg").mkdir(parents=True)
    (src / "pkg" / "main.py").write_text("x = 1\n", encoding="utf-8")
    (src / "README.md").write_text("# demo\n", encoding="utf-8")
    temp_root = tmp_path / "ws_root"
    with FileUploadHandler(temp_root=temp_root).prepare_directory(src) as ws:
        ws_dir = ws.workspace_dir
        assert ws.file_count == 2
        assert ws.files == ("README.md", "pkg/main.py")
        assert ws.source_kind == "directory"
    assert not ws_dir.exists()


@pytest.mark.parametrize("bad_path", [
    "../escape.py",
    "a/../../escape.py",
    r"..\escape.py",
    r"a\..\..\escape.py",
])
def test_path_traversal_rejected(tmp_path: Path, bad_path: str):
    zp = _make_zip(tmp_path / "trav.zip", [(bad_path, "boom", None)])
    temp_root = tmp_path / "ws_root"
    with pytest.raises(UploadValidationError) as exc:
        FileUploadHandler(temp_root=temp_root).prepare_zip(zp)
    assert exc.value.code == "PATH_TRAVERSAL"
    assert list(temp_root.iterdir()) == []


@pytest.mark.parametrize("bad_path", ["/etc/passwd", r"\windows\system32\cmd.exe"])
def test_absolute_path_rejected(tmp_path: Path, bad_path: str):
    zp = _make_zip(tmp_path / "abs.zip", [(bad_path, "boom", None)])
    with pytest.raises(UploadValidationError) as exc:
        FileUploadHandler(temp_root=tmp_path / "ws_root").prepare_zip(zp)
    assert exc.value.code == "ABSOLUTE_PATH"


@pytest.mark.parametrize("bad_path", ["C:/evil.py", r"D:\evil.py", r"\\server\share\evil.py"])
def test_windows_drive_and_unc_rejected(tmp_path: Path, bad_path: str):
    zp = _make_zip(tmp_path / "drv.zip", [(bad_path, "boom", None)])
    with pytest.raises(UploadValidationError) as exc:
        FileUploadHandler(temp_root=tmp_path / "ws_root").prepare_zip(zp)
    assert exc.value.code == "ABSOLUTE_PATH"


@pytest.mark.parametrize("bad_path", ["CON", "src/NUL.txt", "COM1.py", "LPT9.log", "aux", "file. "])
def test_windows_reserved_filename_rejected(tmp_path: Path, bad_path: str):
    zp = _make_zip(tmp_path / "res.zip", [(bad_path, "boom", None)])
    with pytest.raises(UploadValidationError) as exc:
        FileUploadHandler(temp_root=tmp_path / "ws_root").prepare_zip(zp)
    assert exc.value.code == "WINDOWS_RESERVED_NAME"


def test_alternate_data_stream_rejected(tmp_path: Path):
    zp = _make_zip(tmp_path / "ads.zip", [("src/secret.txt:hidden", "boom", None)])
    with pytest.raises(UploadValidationError) as exc:
        FileUploadHandler(temp_root=tmp_path / "ws_root").prepare_zip(zp)
    assert exc.value.code == "ALTERNATE_DATA_STREAM"


def test_duplicate_and_case_insensitive_duplicate_paths(tmp_path: Path):
    zp_dup = _make_zip(tmp_path / "dup.zip", [("a.py", "1", None), ("a.py", "2", None)])
    with pytest.raises(UploadValidationError) as exc1:
        FileUploadHandler(temp_root=tmp_path / "ws1").prepare_zip(zp_dup)
    assert exc1.value.code == "DUPLICATE_PATH"

    zp_case = _make_zip(tmp_path / "case.zip", [("App.py", "1", None), ("app.py", "2", None)])
    with pytest.raises(UploadValidationError) as exc2:
        FileUploadHandler(temp_root=tmp_path / "ws2").prepare_zip(zp_case)
    assert exc2.value.code == "DUPLICATE_PATH"


def test_symlink_rejected_in_zip_and_directory(tmp_path: Path):
    zp = _make_zip(tmp_path / "sym.zip", [("link.py", "/etc/passwd", {"mode": 0o120777})])
    with pytest.raises(UploadValidationError) as exc:
        FileUploadHandler(temp_root=tmp_path / "ws").prepare_zip(zp)
    assert exc.value.code == "SYMLINK_REJECTED"

    # Directory symlink check via mocked is_symlink (avoids Windows admin privilege requirement)
    src = tmp_path / "srcdir"
    src.mkdir()
    target_file = src / "evil.py"
    target_file.write_text("x=1", encoding="utf-8")
    real_lstat = Path.lstat

    def fake_lstat(self, *args, **kwargs):
        if self == target_file:
            class _FakeStat:
                st_mode = stat.S_IFLNK | 0o777
                st_size = 10
            return _FakeStat()
        return real_lstat(self, *args, **kwargs)

    with patch.object(Path, "lstat", fake_lstat):
        with pytest.raises(UploadValidationError) as exc2:
            FileUploadHandler(temp_root=tmp_path / "ws2").prepare_directory(src)
    assert exc2.value.code == "SYMLINK_REJECTED"


def test_special_files_rejected(tmp_path: Path):
    for mode in (0o010644, 0o020644, 0o060644, 0o140644):
        zp = _make_zip(tmp_path / f"spec_{mode}.zip", [("devnode", "x", {"mode": mode})])
        with pytest.raises(UploadValidationError) as exc:
            FileUploadHandler(temp_root=tmp_path / "ws").prepare_zip(zp)
        assert exc.value.code == "SPECIAL_FILE_REJECTED"


def test_encrypted_entry_rejected(tmp_path: Path):
    zp = _make_zip(tmp_path / "enc.zip", [("secret.py", "data", None)])
    real_infolist = zipfile.ZipFile.infolist

    def enc_infolist(self):
        infos = real_infolist(self)
        for inf in infos:
            inf.flag_bits |= 0x1
        return infos

    with patch.object(zipfile.ZipFile, "infolist", enc_infolist):
        with pytest.raises(UploadValidationError) as exc:
            FileUploadHandler(temp_root=tmp_path / "ws").prepare_zip(zp)
    assert exc.value.code == "ENCRYPTED_ENTRY"


def test_compression_ratio_limit_enforced(tmp_path: Path):
    bomb_bytes = b"A" * 200_000
    zp = _make_zip(tmp_path / "bomb.zip", [("bomb.txt", bomb_bytes, None)])
    limits = UploadLimits(max_compression_ratio=20.0)
    with pytest.raises(UploadValidationError) as exc:
        FileUploadHandler(limits=limits, temp_root=tmp_path / "ws").prepare_zip(zp)
    assert exc.value.code == "COMPRESSION_RATIO_EXCEEDED"


def test_per_file_and_cumulative_size_limits_including_spoofed_header(tmp_path: Path):
    zp_big = _make_zip(tmp_path / "big.zip", [("big.py", b"x" * 2048, None)])
    with pytest.raises(UploadValidationError) as exc1:
        FileUploadHandler(limits=UploadLimits(max_file_bytes=1024), temp_root=tmp_path / "ws1").prepare_zip(zp_big)
    assert exc1.value.code == "FILE_TOO_LARGE"

    zp_tot = _make_zip(tmp_path / "tot.zip", [("a.py", b"a" * 600, None), ("b.py", b"b" * 600, None)])
    with pytest.raises(UploadValidationError) as exc2:
        FileUploadHandler(limits=UploadLimits(max_total_bytes=1000), temp_root=tmp_path / "ws2").prepare_zip(zp_tot)
    assert exc2.value.code == "TOTAL_SIZE_EXCEEDED"

    # Spoofed metadata: small declared ZipInfo.file_size while stream yields > max_total_bytes
    zp_small = _make_zip(tmp_path / "small.zip", [("a.py", b"a" * 10, None), ("b.py", b"b" * 10, None)])
    ws_root = tmp_path / "ws_spoof"
    with patch.object(zipfile.ZipFile, "open", side_effect=lambda *a, **kw: io.BytesIO(b"Z" * 600)):
        with pytest.raises(UploadValidationError) as exc3:
            FileUploadHandler(
                limits=UploadLimits(max_total_bytes=1000, max_file_bytes=2000, max_compression_ratio=200.0),
                temp_root=ws_root,
            ).prepare_zip(zp_small)
    assert exc3.value.code == "TOTAL_SIZE_EXCEEDED"
    assert list(ws_root.iterdir()) == []


def test_file_count_and_depth_limits(tmp_path: Path):
    zp_cnt = _make_zip(tmp_path / "cnt.zip", [(f"f{i}.py", "x", None) for i in range(6)])
    with pytest.raises(UploadValidationError) as exc1:
        FileUploadHandler(limits=UploadLimits(max_files=5), temp_root=tmp_path / "ws1").prepare_zip(zp_cnt)
    assert exc1.value.code == "FILE_COUNT_EXCEEDED"

    deep = "/".join(f"d{i}" for i in range(6)) + "/f.py"
    zp_deep = _make_zip(tmp_path / "deep.zip", [(deep, "x", None)])
    with pytest.raises(UploadValidationError) as exc2:
        FileUploadHandler(limits=UploadLimits(max_depth=4), temp_root=tmp_path / "ws2").prepare_zip(zp_deep)
    assert exc2.value.code == "DEPTH_EXCEEDED"


def test_file_directory_path_conflict(tmp_path: Path):
    zp1 = _make_zip(tmp_path / "c1.zip", [("pkg", "file", None), ("pkg/sub.py", "x", None)])
    with pytest.raises(UploadValidationError) as exc1:
        FileUploadHandler(temp_root=tmp_path / "ws1").prepare_zip(zp1)
    assert exc1.value.code == "PATH_CONFLICT"

    zp2 = _make_zip(tmp_path / "c2.zip", [("pkg/sub.py", "x", None), ("pkg", "file", None)])
    with pytest.raises(UploadValidationError) as exc2:
        FileUploadHandler(temp_root=tmp_path / "ws2").prepare_zip(zp2)
    assert exc2.value.code == "PATH_CONFLICT"


def test_cleanup_on_failure_and_repeated_concurrent_invocations(tmp_path: Path):
    zp_ok = _make_zip(tmp_path / "ok.zip", [("src/main.py", "a = 1\n", None)])
    ws_root = tmp_path / "ws_concurrent"

    def _run_once(idx: int) -> str:
        with FileUploadHandler(temp_root=ws_root).prepare_zip(zp_ok) as ws:
            assert (ws.source_root / "src" / "main.py").is_file()
            return str(ws.workspace_dir)

    with ThreadPoolExecutor(max_workers=4) as pool:
        dirs = list(pool.map(_run_once, range(8)))
    assert len(set(dirs)) == 8
    assert list(ws_root.iterdir()) == []

    # Invalid archive cleanup & handler exit cleanup
    bad_zip = tmp_path / "bad.zip"
    bad_zip.write_bytes(b"not a zip archive")
    with pytest.raises(UploadValidationError) as exc:
        FileUploadHandler(temp_root=ws_root).prepare_zip(bad_zip)
    assert exc.value.code == "INVALID_ARCHIVE"
    assert list(ws_root.iterdir()) == []

    assert generate_file_tree(["a/b.py", "a/c.py"]) == {"a": {"b.py": "file", "c.py": "file"}}
