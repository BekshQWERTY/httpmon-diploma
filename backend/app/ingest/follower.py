"""Чтение новых строк из растущего файла журнала (аналог tail -f)."""
import os
from dataclasses import dataclass

MAX_CHUNK = 8 * 1024 * 1024


@dataclass(frozen=True)
class FileState:
    inode: int
    offset: int


def read_new_lines(path: str, state: FileState | None, max_bytes: int = MAX_CHUNK) -> tuple[list[str], FileState | None]:
    """Возвращает полные строки, появившиеся после сохранённой позиции, и новую позицию.

    * Незаконченная последняя строка не читается: Zeek ещё дописывает её.
    * Если файл подменили (другой inode) или обрезали, чтение начинается с начала.
    * Если файла нет, позиция не меняется.
    """
    try:
        st = os.stat(path)
    except FileNotFoundError:
        return [], state

    offset = 0
    if state is not None and state.inode == st.st_ino and state.offset <= st.st_size:
        offset = state.offset
    if offset == st.st_size:
        return [], FileState(st.st_ino, offset)

    with open(path, "rb") as f:
        f.seek(offset)
        chunk = f.read(max_bytes)

    end = chunk.rfind(b"\n")
    if end == -1:
        return [], FileState(st.st_ino, offset)

    lines = chunk[: end + 1].decode("utf-8", errors="replace").splitlines()
    return lines, FileState(st.st_ino, offset + end + 1)
