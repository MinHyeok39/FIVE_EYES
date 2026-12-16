"""마이그레이션 0004(AI 미탐 의심, 결정 E3). 시험 기준 K3·K7: v3 DB(0001~0003)에 적용해도 행이 그대로이고, 적용 전에 자동 백업하며,
기존 티켓의 origin은 NULL이고, 점수 스냅숏 표는 추가 전용이다."""
import shutil
import sqlite3

import pytest

from app.tickets import MIGRATIONS_DIR, TicketStore

ROW = dict(ticket_id='FE-1', event_key='v1.fiveeyes_web.1.' + 'a' * 64, event_time='2026-11-25T10:00:00+09:00', path='/a.php', query='q=1',
           risk=54, band='suspect', label='suspect_unpaired', threshold=38, evidence_json='[]', pairing_version='source-60-v1',
           model_sha256='b' * 64, attached_by='analyst', attached_at='2026-11-25T10:01:00+09:00')


@pytest.fixture
def v3(tmp_path):
    """0001~0003만 있는 폴더로 만든 v3 DB와 티켓 2건(SQL로 직접)."""
    folder = tmp_path / 'migrations'
    folder.mkdir()
    for name in ('0001_init.sql', '0002_escalation_tracking.sql', '0003_mdr_alerts.sql'):
        shutil.copy(MIGRATIONS_DIR / name, folder / name)
    store = TicketStore(tmp_path / 'data', folder)
    assert store.migrate() == 3
    conn = sqlite3.connect(store.path)
    for tid in ('FE-1', 'FE-2'):
        conn.execute("INSERT INTO tickets (id, title, severity, created_by, created_at, updated_at) VALUES (?, 't', 'low', 'analyst', 'c', 'u')", (tid,))
    conn.commit()
    conn.close()
    shutil.copy(MIGRATIONS_DIR / '0004_ai_suspect.sql', folder / '0004_ai_suspect.sql')
    return store


def counts(path):
    conn = sqlite3.connect(path)
    try:
        return {t: conn.execute(f'SELECT COUNT(*) FROM {t}').fetchone()[0] for t in ('tickets', 'ticket_events', 'ticket_history')}
    finally:
        conn.close()


def test_K7_v3_to_v4_keeps_rows_backs_up_and_leaves_origin_null(v3):
    before = counts(v3.path)
    assert v3.migrate() == 4 and v3.schema_version() == 4
    assert counts(v3.path) == before
    conn = sqlite3.connect(v3.path)
    assert [r[0] for r in conn.execute('SELECT origin FROM tickets ORDER BY id')] == [None, None]
    conn.close()
    backups = list((v3.data_dir / 'backups').iterdir())
    assert len(backups) == 1 and 'before-v4' in backups[0].name
    assert v3.migrate() == 4 and len(list((v3.data_dir / 'backups').iterdir())) == 1  # 다시 실행해도 무해


def test_origin_and_score_checks(v3):
    v3.migrate()
    conn = sqlite3.connect(v3.path)
    conn.execute('PRAGMA foreign_keys=ON')
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute("UPDATE tickets SET origin='other' WHERE id='FE-1'")
    conn.execute("UPDATE tickets SET origin='ai_suspect' WHERE id='FE-1'")
    columns = ', '.join(ROW)
    marks = ', '.join(f':{k}' for k in ROW)
    conn.execute(f'INSERT INTO ticket_ai_scores ({columns}) VALUES ({marks})', ROW)
    for bad in (dict(risk=101), dict(band='high'), dict(label='model_mismatch'), dict(ids_state='maybe'), dict(ids_unit='host'),
                dict(ticket_id='FE-404')):
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(f'INSERT INTO ticket_ai_scores ({columns}, ids_state, ids_unit) VALUES ({marks}, :ids_state, :ids_unit)',
                         {**ROW, 'event_key': 'v1.fiveeyes_web.2.' + 'c' * 64, 'ids_state': None, 'ids_unit': None, **bad})
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(f'INSERT INTO ticket_ai_scores ({columns}) VALUES ({marks})', ROW)  # 같은 티켓·같은 키는 한 번
    conn.commit()
    conn.close()


def test_K3_scores_are_append_only(v3):
    v3.migrate()
    conn = sqlite3.connect(v3.path)
    columns, marks = ', '.join(ROW), ', '.join(f':{k}' for k in ROW)
    conn.execute(f'INSERT INTO ticket_ai_scores ({columns}) VALUES ({marks})', ROW)
    conn.commit()
    with pytest.raises(sqlite3.IntegrityError, match='append-only'):
        conn.execute('UPDATE ticket_ai_scores SET risk=10')
    with pytest.raises(sqlite3.IntegrityError, match='never deleted'):
        conn.execute('DELETE FROM ticket_ai_scores')
    conn.close()


def test_new_databases_get_v4(tmp_path):
    store = TicketStore(tmp_path / 'fresh')
    assert store.migrate() == 4
