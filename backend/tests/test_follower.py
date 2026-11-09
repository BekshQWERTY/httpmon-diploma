import os

from app.ingest.follower import read_new_lines


def test_reads_only_complete_lines(tmp_path):
    log = tmp_path / "http.log"
    log.write_bytes(b'{"a":1}\n{"b":2}\n{"c":')

    lines, state = read_new_lines(str(log), None)
    assert lines == ['{"a":1}', '{"b":2}'] and state.offset == 16

    with log.open("ab") as f:
        f.write(b"3}\n")
    lines, state2 = read_new_lines(str(log), state)
    assert lines == ['{"c":3}']

    lines, state3 = read_new_lines(str(log), state2)
    assert lines == [] and state3 == state2


def test_missing_file(tmp_path):
    assert read_new_lines(str(tmp_path / "none.log"), None) == ([], None)


def test_truncated_file_is_read_from_start(tmp_path):
    log = tmp_path / "http.log"
    log.write_bytes(b'{"a":1}\n{"b":2}\n{"c":3}\n')
    _, state = read_new_lines(str(log), None)

    log.write_bytes(b'{"x":1}\n')  # тот же inode, файл стал короче
    lines, _ = read_new_lines(str(log), state)
    assert lines == ['{"x":1}']


def test_rotated_file_is_read_from_start(tmp_path):
    log = tmp_path / "http.log"
    log.write_bytes(b'{"a":1}\n{"b":2}\n')
    _, state = read_new_lines(str(log), None)

    os.rename(log, tmp_path / "http.old.log")
    log.write_bytes(b'{"n":1}\n{"n":2}\n{"n":3}\n')  # новый файл — новый inode
    lines, new_state = read_new_lines(str(log), state)
    assert lines == ['{"n":1}', '{"n":2}', '{"n":3}'] and new_state.inode != state.inode


def test_tail_of_rotated_file_is_not_lost(tmp_path):
    """Zeek дописал строку и сразу переименовал файл — строка не теряется."""
    log = tmp_path / "http.log"
    log.write_bytes(b'{"a":1}\n')
    _, state = read_new_lines(str(log), None)
    with log.open("ab") as f:
        f.write(b'{"a":2}\n')  # дописано после последнего чтения
    os.rename(log, tmp_path / "http.2026-11-09-14-00-00.log")
    log.write_bytes(b'{"b":1}\n')

    lines, state = read_new_lines(str(log), state)
    assert lines == ['{"a":2}']  # сначала хвост старого файла
    lines, state = read_new_lines(str(log), state)
    assert lines == ['{"b":1}']  # затем новый файл с начала
    assert read_new_lines(str(log), state)[0] == []


def test_restart_after_rotation_finds_old_file(tmp_path):
    """Загрузчик был выключен, пока Zeek перезапускался: прежний файл находится по inode."""
    log = tmp_path / "http.log"
    log.write_bytes(b'{"a":1}\n{"a":2}\n')
    _, state = read_new_lines(str(log), None)
    with log.open("ab") as f:
        f.write(b'{"a":3}\n{"a":4}\n')
    os.rename(log, tmp_path / "http.2026-11-09-14-00-00.log")
    log.write_bytes(b'{"b":1}\n{"b":2}\n{"b":3}\n')

    collected = []
    for _ in range(4):
        lines, state = read_new_lines(str(log), state)
        collected += lines
    assert collected == ['{"a":3}', '{"a":4}', '{"b":1}', '{"b":2}', '{"b":3}']


def test_recreated_file_that_grew_past_old_offset_is_read_from_start(tmp_path):
    """Ошибка, найденная на стенде: новый файл успел вырасти больше старой позиции."""
    log = tmp_path / "http.log"
    log.write_bytes(b'{"a":1}\n')
    _, state = read_new_lines(str(log), None)
    log.write_bytes(b'{"b":1}\n{"b":2}\n{"b":3}\n')  # тот же inode, другое содержимое, длиннее
    lines, _ = read_new_lines(str(log), state)
    assert lines == ['{"b":1}', '{"b":2}', '{"b":3}']


def test_deleted_rotated_file_does_not_block_reading(tmp_path):
    log = tmp_path / "http.log"
    log.write_bytes(b'{"a":1}\n')
    _, state = read_new_lines(str(log), None)
    log.unlink()
    lines, same_state = read_new_lines(str(log), state)
    assert lines == [] and same_state == state  # файла нет — ждём
    log.write_bytes(b'{"b":1}\n')
    assert read_new_lines(str(log), state)[0] == ['{"b":1}']


def test_unfinished_first_line_does_not_break_identity(tmp_path):
    log = tmp_path / "http.log"
    log.write_bytes(b'{"a":')
    lines, state = read_new_lines(str(log), None)
    assert lines == [] and state.head == ""
    with log.open("ab") as f:
        f.write(b'1}\n{"a":2}\n')
    lines, state = read_new_lines(str(log), state)
    assert lines == ['{"a":1}', '{"a":2}'] and state.head
