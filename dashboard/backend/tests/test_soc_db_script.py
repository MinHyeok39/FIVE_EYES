import importlib.util
import stat
from pathlib import Path

import pytest

from app.tickets import TicketStore

SCRIPT = Path(__file__).resolve().parents[2] / 'scripts' / 'soc_db.py'
spec = importlib.util.spec_from_file_location('soc_db', SCRIPT)
soc_db = importlib.util.module_from_spec(spec)
spec.loader.exec_module(soc_db)


@pytest.fixture
def store(tmp_path):
    current = TicketStore(tmp_path / 'live')
    current.migrate()
    ticket = current.create(dict(title='원본', severity='low', assignee='시험담당'), [], 'analyst')['ticket']['id']
    current.set_status(ticket, 'investigating', None, 'analyst')  # 단계 잠금: 접수 상태에서는 메모를 받지 않으므로 이력 1건을 상태 변경으로
    return current


def test_backup_then_restore_elsewhere_has_the_same_counts(store, tmp_path, capsys):
    assert soc_db.main(['backup', '--db', str(store.path), '--out-dir', str(tmp_path / 'backups')]) == 0
    files = list((tmp_path / 'backups').iterdir())
    assert len(files) == 1 and files[0].name.startswith('soc-') and files[0].suffix == '.db'
    target = tmp_path / 'other' / 'restored.db'
    assert soc_db.main(['restore', str(files[0]), str(target)]) == 0
    assert soc_db.counts(target) == soc_db.counts(store.path) == dict(tickets=1, ticket_events=0, ticket_history=2, response_requests=0)
    assert 'tickets=1' in capsys.readouterr().out


def test_backup_of_a_database_in_use_includes_uncheckpointed_writes(store, tmp_path):
    holder = store._connect()  # keeps the WAL from being folded into the main file
    store.create(dict(title='방금 쓴 것', severity='low'), [], 'analyst')
    _, values = soc_db.backup(store.path, tmp_path / 'b')
    holder.close()
    assert values['tickets'] == 2


def test_backup_files_and_folder_are_private(store, tmp_path):
    target, _ = soc_db.backup(store.path, tmp_path / 'private')
    assert stat.S_IMODE(target.stat().st_mode) == 0o600 and stat.S_IMODE(target.parent.stat().st_mode) == 0o700


def test_restored_database_is_usable_by_the_app(store, tmp_path):
    target, _ = soc_db.backup(store.path, tmp_path / 'b')
    soc_db.restore(target, tmp_path / 'again' / 'soc.db')
    again = TicketStore(tmp_path / 'again')
    assert again.migrate() == store.schema_version() and again.list()['rows'][0]['title'] == '원본'


def test_restore_never_overwrites(store, tmp_path, capsys):
    target, _ = soc_db.backup(store.path, tmp_path / 'b')
    existing = tmp_path / 'existing.db'
    existing.write_bytes(b'keep me')
    assert soc_db.main(['restore', str(target), str(existing)]) == 1
    assert existing.read_bytes() == b'keep me' and '덮어쓰지' in capsys.readouterr().err


def test_backup_does_not_change_the_source(store, tmp_path):
    before = soc_db.counts(store.path)
    soc_db.backup(store.path, tmp_path / 'b')
    assert soc_db.counts(store.path) == before


@pytest.mark.parametrize('args', [['backup', '--db', '/nonexistent/soc.db', '--out-dir', '{tmp}/x'], ['restore', '/nonexistent/a.db', '{tmp}/b.db'], ['counts', '/nonexistent/a.db']])
def test_missing_file_fails_cleanly_and_makes_nothing(args, tmp_path):
    assert soc_db.main([a.replace('{tmp}', str(tmp_path)) for a in args]) == 1
    assert not (tmp_path / 'b.db').exists()


def test_damaged_backup_is_refused(tmp_path):
    bad = tmp_path / 'bad.db'
    bad.write_bytes(b'this is not a database file at all' * 100)
    assert soc_db.main(['restore', str(bad), str(tmp_path / 'out.db')]) == 1
    assert not (tmp_path / 'out.db').exists()
