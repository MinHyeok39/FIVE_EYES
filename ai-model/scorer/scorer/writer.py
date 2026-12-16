"""Append-only JSON line files (Splunk monitors them). One batch = one os.write on an O_APPEND descriptor, then fsync.

After an abnormal end the output may hold lines the checkpoint did not commit (the run died between the write and the
checkpoint) or a cut last line (it died during the write). recover() reads the uncommitted part so those records are not
written twice, and ends a cut line with a newline so the next record starts on its own line.
"""
import json
import os

MODE = 0o640


def _write_all(fd, data):
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view):]


def append_lines(path, lines):
    """Append lines (str, without newline) in one write. Returns {'inode', 'bytes'} of the file after the write."""
    data = ''.join(line + '\n' for line in lines).encode('utf-8')
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, MODE)
    try:
        if data:
            _write_all(fd, data)
            os.fsync(fd)
        st = os.fstat(fd)
    finally:
        os.close(fd)
    return {'inode': st.st_ino, 'bytes': st.st_size}


def position(path):
    """Committed position. A file that does not exist yet is {'inode': None, 'bytes': 0}: all of it will be uncommitted."""
    try:
        st = os.stat(path)
    except FileNotFoundError:
        return {'inode': None, 'bytes': 0}
    return {'inode': st.st_ino, 'bytes': st.st_size}


def _uncommitted_bytes(path, committed):
    """Bytes written after the committed position, following one rotation (path.1) if the inode changed."""
    chunks = []
    try:
        st = os.stat(path)
    except FileNotFoundError:
        return chunks
    if not committed or committed.get('inode') is None:
        start = 0                                   # no file at commit time: everything in it is uncommitted
    elif committed['inode'] != st.st_ino:
        rotated = path + '.1'
        try:
            rst = os.stat(rotated)
            if rst.st_ino == committed['inode'] and rst.st_size > committed['bytes']:
                with open(rotated, 'rb') as handle:
                    handle.seek(committed['bytes'])
                    chunks.append(handle.read())
        except FileNotFoundError:
            pass
        start = 0
    else:
        start = committed['bytes']
    if st.st_size > start:
        with open(path, 'rb') as handle:
            handle.seek(start)
            chunks.append(handle.read())
    return chunks


def recover(path, committed):
    """Return (records, repaired): complete valid JSON records after the committed position, and whether a cut last line
    was closed with a newline."""
    records, repaired = [], False
    for chunk in _uncommitted_bytes(path, committed):
        for line in chunk.split(b'\n')[:-1]:
            try:
                rec = json.loads(line.decode('utf-8'))
            except (ValueError, UnicodeDecodeError):
                continue                      # a cut line from an earlier crash, already closed
            if isinstance(rec, dict) and 'record_key' in rec:
                records.append(rec)
    try:
        st = os.stat(path)
        if st.st_size:
            with open(path, 'rb') as handle:
                handle.seek(st.st_size - 1)
                last = handle.read(1)
            if last != b'\n':
                fd = os.open(path, os.O_WRONLY | os.O_APPEND)
                try:
                    _write_all(fd, b'\n')
                    os.fsync(fd)
                finally:
                    os.close(fd)
                repaired = True
    except FileNotFoundError:
        pass
    return records, repaired
