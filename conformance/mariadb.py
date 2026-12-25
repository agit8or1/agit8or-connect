"""Disposable CI database only. Run with PYTHONPATH=python from the repository root."""
import os
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pymysql

from agit8or_connect.sync import apply_change

if os.environ.get('CONNECT_DISPOSABLE_MARIADB') != '1':
    raise SystemExit('Requires an empty disposable MariaDB on loopback port 3307')


def connect():
    return pymysql.connect(host='127.0.0.1', port=3307, user='connect', password='connect-ci-only',
                           database='connect_test', connect_timeout=5, read_timeout=20)


def receive(fail=False):
    db = connect()
    try:
        db.begin()
        with db.cursor() as c:
            def write(change):
                c.execute('INSERT INTO domain_writes VALUES (1)')
                if fail:
                    raise RuntimeError('simulate failed write')
            change = dict(event_key='a'*64, subject_key='b'*64, payload_hash='c'*64, revision=1)
            result = apply_change(c, change, write, dialect='mysql')
        db.commit()
        return result
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


db = connect()
try:
    with db.cursor() as c:
        c.execute('CREATE TABLE domain_writes (revision BIGINT PRIMARY KEY) ENGINE=InnoDB')
        for sql in Path('integration/sync.sql').read_text().split(';'):
            if sql.strip():
                c.execute(sql)
        c.execute("SELECT engine FROM information_schema.tables WHERE table_schema=DATABASE()")
        assert [r[0] for r in c.fetchall()] == ['InnoDB'] * 3
    db.commit()
    try:
        receive(True)
    except RuntimeError as exc:
        assert str(exc) == 'simulate failed write'
    else:
        raise AssertionError('expected rollback')
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(lambda _: receive(), range(64)))
    assert results.count('applied') == 1 and results.count('duplicate') == 63
    subprocess.run(['php', 'conformance/mariadb.php'], check=True)
    subprocess.run(['node', 'conformance/mariadb.ts'], check=True)
    with db.cursor() as c:
        c.execute('SELECT revision FROM domain_writes ORDER BY revision')
        assert [r[0] for r in c.fetchall()] == [1, 2, 3]
        c.execute('SELECT revision FROM connect_sync_cursor')
        assert c.fetchall() == ((3,),)
    print('MariaDB verified rollback, 64-way delivery, PHP and TypeScript recovery and revision ordering')
finally:
    db.close()
