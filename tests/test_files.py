"""Tests du transfert de fichiers sécurisé (shared.files)."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from shared.files import (
    ChecksumMismatchError,
    FileReceiver,
    FileTooLargeError,
    FileTransferError,
    PathTraversalError,
    build_offer,
    decode_chunk,
    encode_chunk,
    read_chunks,
    resolve_safe_path,
    sha256_bytes,
    sha256_file,
    split_bytes,
)


# ----- resolve_safe_path : anti-traversée ----- #


def test_resolve_safe_path_nominal(tmp_path: Path) -> None:
    result = resolve_safe_path(tmp_path, "sous/dossier/fichier.txt")
    assert result == (tmp_path / "sous/dossier/fichier.txt").resolve()
    assert tmp_path.resolve() in result.parents


def test_resolve_safe_path_blocks_parent_traversal(tmp_path: Path) -> None:
    with pytest.raises(PathTraversalError):
        resolve_safe_path(tmp_path, "../../etc/passwd")


def test_resolve_safe_path_blocks_absolute(tmp_path: Path) -> None:
    with pytest.raises(PathTraversalError):
        resolve_safe_path(tmp_path, "/etc/passwd")


def test_resolve_safe_path_blocks_windows_absolute(tmp_path: Path) -> None:
    with pytest.raises(PathTraversalError):
        resolve_safe_path(tmp_path, "C:\\Windows\\win.ini")


# ----- intégrité SHA-256 ----- #


def test_sha256_bytes_known_vector() -> None:
    assert sha256_bytes(b"") == hashlib.sha256(b"").hexdigest()
    assert sha256_bytes(b"abc") == hashlib.sha256(b"abc").hexdigest()


def test_sha256_file_matches_bytes(tmp_path: Path) -> None:
    content = b"contenu de test" * 1000
    f = tmp_path / "data.bin"
    f.write_bytes(content)
    assert sha256_file(f) == sha256_bytes(content)


# ----- découpage / encodage ----- #


def test_split_bytes_sizes() -> None:
    chunks = split_bytes(b"0123456789", chunk_size=4)
    assert chunks == [b"0123", b"4567", b"89"]


def test_split_empty_yields_one_empty_chunk() -> None:
    assert split_bytes(b"", chunk_size=4) == [b""]


def test_chunk_encode_decode_roundtrip() -> None:
    payload = encode_chunk(7, b"\x00\x01binaire\xff")
    index, data = decode_chunk(payload)
    assert index == 7
    assert data == b"\x00\x01binaire\xff"


def test_decode_chunk_invalid() -> None:
    with pytest.raises(FileTransferError):
        decode_chunk({"index": 0, "data": "pas du base64 !!!"})


# ----- réception bout en bout ----- #


def test_receiver_roundtrip_writes_file(tmp_path: Path) -> None:
    src = tmp_path / "src.bin"
    src.write_bytes(b"charge utile binaire" * 5000)
    root = tmp_path / "reçus"

    receiver = FileReceiver(root)
    incoming = receiver.begin(build_offer(src, name="copie.bin", chunk_size=4096))
    for chunk in read_chunks(src, chunk_size=4096):
        receiver.accept_chunk(incoming, chunk)
    written = receiver.finish(incoming)

    assert written == (root / "copie.bin").resolve()
    assert written.read_bytes() == src.read_bytes()
    assert incoming.received_chunks > 1


def test_receiver_rejects_oversized_offer(tmp_path: Path) -> None:
    receiver = FileReceiver(tmp_path, max_size=10)
    with pytest.raises(FileTooLargeError):
        receiver.begin({"name": "big.bin", "size": 100, "sha256": ""})


def test_receiver_rejects_traversal_name(tmp_path: Path) -> None:
    receiver = FileReceiver(tmp_path)
    with pytest.raises(PathTraversalError):
        receiver.begin({"name": "../evil.bin", "size": 1, "sha256": ""})


def test_receiver_rejects_missing_name(tmp_path: Path) -> None:
    receiver = FileReceiver(tmp_path)
    with pytest.raises(FileTransferError):
        receiver.begin({"name": "  ", "size": 1, "sha256": ""})


def test_receiver_detects_checksum_mismatch(tmp_path: Path) -> None:
    receiver = FileReceiver(tmp_path)
    incoming = receiver.begin({"name": "f.bin", "size": 3, "sha256": "deadbeef"})
    receiver.accept_chunk(incoming, encode_chunk(0, b"abc"))
    with pytest.raises(ChecksumMismatchError):
        receiver.finish(incoming)


def test_receiver_detects_size_mismatch(tmp_path: Path) -> None:
    receiver = FileReceiver(tmp_path)
    incoming = receiver.begin({"name": "f.bin", "size": 10, "sha256": ""})
    receiver.accept_chunk(incoming, encode_chunk(0, b"abc"))  # 3 octets seulement
    with pytest.raises(FileTransferError):
        receiver.finish(incoming)


def test_receiver_chunk_overflow_beyond_announced_size(tmp_path: Path) -> None:
    receiver = FileReceiver(tmp_path)
    incoming = receiver.begin({"name": "f.bin", "size": 2, "sha256": ""})
    with pytest.raises(FileTooLargeError):
        receiver.accept_chunk(incoming, encode_chunk(0, b"trop long"))
