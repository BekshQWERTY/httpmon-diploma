"""Чтение новых строк из растущего файла журнала (аналог tail -F).

Файл узнаётся по паре «inode + отпечаток первой строки»:
* Zeek переименовал файл при ротации или перезапуске (http.log → http.2026-11-09-14-00-00.log) —
  прежний файл находится в том же каталоге по inode и дочитывается до конца, после чего
  чтение продолжается с начала нового http.log;
* файл начат заново на том же месте (усечён или пересоздан с тем же inode) — отпечаток
  первой строки другой, поэтому новый файл читается с начала, а не с прежней позиции;
* незаконченная последняя строка не читается: Zeek ещё дописывает её.
"""
import hashlib
import os
from dataclasses import dataclass

MAX_CHUNK = 8 * 1024 * 1024
HEAD_BYTES = 1024


@dataclass(frozen=True)
class FileState:
    inode: int
    offset: int
    head: str = ""  # отпечаток первой строки; пусто — строка ещё не дописана или состояние старой версии


def _head(f) -> str:
    f.seek(0)
    data = f.read(HEAD_BYTES)
    end = data.find(b"\n")
    if end == -1 and len(data) < HEAD_BYTES:
        return ""
    return hashlib.sha256(data if end == -1 else data[:end]).hexdigest()[:32]


def _identity(path: str) -> tuple[int, str] | None:
    try:
        with open(path, "rb") as f:
            return os.fstat(f.fileno()).st_ino, _head(f)
    except FileNotFoundError:
        return None


def _same(identity: tuple[int, str], state: FileState) -> bool:
    inode, head = identity
    if inode != state.inode:
        return False
    return not state.head or not head or head == state.head


def _find_rotated(path: str, state: FileState) -> str | None:
    """Файл, в который Zeek переименовал прежний журнал: тот же inode и та же первая строка."""
    try:
        entries = list(os.scandir(os.path.dirname(path) or "."))
    except OSError:
        return None
    for entry in entries:
        try:
            if entry.path == path or not entry.is_file(follow_symlinks=False) or entry.inode() != state.inode:
                continue
            identity = _identity(entry.path)
            if identity and _same(identity, state):
                return entry.path
        except OSError:
            continue
    return None


def _read(path: str, offset: int, max_bytes: int) -> tuple[list[str], FileState] | None:
    try:
        f = open(path, "rb")
    except FileNotFoundError:
        return None
    with f:
        size = os.fstat(f.fileno()).st_size
        inode = os.fstat(f.fileno()).st_ino
        head = _head(f)
        if offset > size:
            offset = 0
        f.seek(offset)
        chunk = f.read(max_bytes)
    end = chunk.rfind(b"\n")
    if end == -1:
        return [], FileState(inode, offset, head)
    lines = chunk[: end + 1].decode("utf-8", errors="replace").splitlines()
    return lines, FileState(inode, offset + end + 1, head)


def read_new_lines(path: str, state: FileState | None, max_bytes: int = MAX_CHUNK) -> tuple[list[str], FileState | None]:
    """Возвращает полные строки, появившиеся после сохранённой позиции, и новую позицию.

    Если файла нет, позиция не меняется.
    """
    if state is not None:
        identity = _identity(path)
        if identity is None or not _same(identity, state):
            rotated = _find_rotated(path, state)
            if rotated:
                result = _read(rotated, state.offset, max_bytes)
                if result and result[0]:
                    return result  # сначала дочитываем переименованный файл
            if identity is None:
                return [], state  # нового файла ещё нет
            state = None  # прежний файл прочитан или исчез — новый читаем с начала
    result = _read(path, state.offset if state else 0, max_bytes)
    if result is None:
        return [], state
    return result
