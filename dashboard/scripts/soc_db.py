#!/usr/bin/env python3
"""Back up, restore and count the ticket database. Standard library only.

Run as the service account from a login shell, not from the service: the service cannot write to the home directory.

  scripts/soc_db.py backup [--db PATH] [--out-dir PATH]
  scripts/soc_db.py restore BACKUP TARGET
  scripts/soc_db.py counts PATH

restore never overwrites: TARGET must not exist. To replace the operating database, see README.
"""
import argparse
import os
import sqlite3
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

DEFAULT_DB = '/var/lib/five-eyes-soc/soc.db'
DEFAULT_OUT = '~/fe-backup/soc-db'
TABLES = ('tickets', 'ticket_events', 'ticket_history', 'response_requests')
KST = timezone(timedelta(hours=9))


class SocDbError(Exception):
    pass


def open_read_only(path):
    path = Path(path)
    if not path.is_file():
        raise SocDbError(f'파일이 없습니다: {path}')
    # WAL still needs its -shm file, so this is not immutable mode: a live database gives a consistent view.
    return sqlite3.connect(f'file:{path.as_posix()}?mode=ro', uri=True)


def table_counts(conn):
    return {table: conn.execute(f'SELECT COUNT(*) FROM {table}').fetchone()[0] for table in TABLES}


def check(conn):
    result = conn.execute('PRAGMA integrity_check').fetchone()[0]
    if result != 'ok':
        raise SocDbError(f'무결성 검사 실패: {result}')


def copy_database(source, target_path):
    """Online backup: consistent even while the service is writing. The file is private before any data reaches it."""
    os.close(os.open(target_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
    target = sqlite3.connect(target_path)
    try:
        source.backup(target)
        check(target)
        return table_counts(target)
    finally:
        target.close()


def backup(db, out_dir):
    folder = Path(out_dir).expanduser()
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    target = folder / f"soc-{datetime.now(KST).strftime('%Y%m%d-%H%M%S')}.db"
    source = open_read_only(db)
    try:
        return target, copy_database(source, target)
    finally:
        source.close()


def restore(backup_file, target):
    target = Path(target)
    if target.exists():
        raise SocDbError(f'이미 있는 파일은 덮어쓰지 않습니다: {target}')
    source = open_read_only(backup_file)
    try:
        check(source)
        target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        return copy_database(source, target)
    finally:
        source.close()


def counts(path):
    conn = open_read_only(path)
    try:
        check(conn)
        return table_counts(conn)
    finally:
        conn.close()


def show(values):
    print(' '.join(f'{table}={values[table]}' for table in TABLES))


def main(argv=None):
    parser = argparse.ArgumentParser(description='FIVE_EYES 티켓 DB 백업·복원·건수 확인')
    commands = parser.add_subparsers(dest='command', required=True)
    b = commands.add_parser('backup', help='온라인 백업을 날짜별 파일로 저장')
    b.add_argument('--db', default=DEFAULT_DB)
    b.add_argument('--out-dir', default=DEFAULT_OUT)
    r = commands.add_parser('restore', help='백업을 새 경로로 복원(덮어쓰지 않음)')
    r.add_argument('backup')
    r.add_argument('target')
    c = commands.add_parser('counts', help='무결성 검사와 표별 건수')
    c.add_argument('path')
    args = parser.parse_args(argv)
    try:
        if args.command == 'backup':
            target, values = backup(args.db, args.out_dir)
            print(f'백업 완료: {target}')
        elif args.command == 'restore':
            values = restore(args.backup, args.target)
            print(f'복원 완료: {args.target}')
        else:
            values = counts(args.path)
        show(values)
    except (SocDbError, sqlite3.Error, OSError) as error:
        print(f'실패: {error}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
