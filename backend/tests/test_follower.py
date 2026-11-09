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
