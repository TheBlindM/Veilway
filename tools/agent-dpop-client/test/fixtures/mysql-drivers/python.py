import hashlib
import json
import os
import sys
from datetime import datetime
from decimal import Decimal

import mysql.connector
from mysql.connector.constants import ClientFlag
from sqlalchemy import create_engine, select, text
from sqlalchemy.dialects.mysql import BLOB, DATETIME, DECIMAL, JSON
from sqlalchemy.engine import URL
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column


class Base(DeclarativeBase):
    pass


class FixtureValue(Base):
    __tablename__ = "fixture_values"
    id: Mapped[int] = mapped_column(primary_key=True)
    time_value: Mapped[datetime] = mapped_column(DATETIME(fsp=6))
    decimal_value: Mapped[Decimal] = mapped_column(DECIMAL(22, 6))
    json_value: Mapped[dict] = mapped_column(JSON)
    binary_value: Mapped[bytes] = mapped_column(BLOB)
    null_value: Mapped[str | None]


def snapshot(rows):
    assert len(rows) == 300
    first = rows[0]
    assert first[1] == datetime(2026, 1, 2, 3, 4, 5, 123456), first[1]
    assert first[2] == Decimal("1234567890123456.012345"), first[2]
    assert first[3] == {"label": "月", "active": True, "n": 7}, first[3]
    assert first[4][:3] == b"\0\xff\1", first[4][:3]
    assert first[5] is None
    assert sum(len(row[4]) for row in rows) > 1024 * 1024
    return [(i, time, number, data, hashlib.sha256(blob).digest(), null)
            for i, time, number, data, blob, null in rows]


def connector(port, user, password, ca):
    tls = dict(ssl_ca=ca, ssl_verify_cert=True, ssl_verify_identity=True) if ca else dict(ssl_disabled=True)
    with mysql.connector.connect(
        host="127.0.0.1", port=port, user=user, password=password,
        database="veilway_fixture", use_pure=True, connection_timeout=5,
        client_flags=[ClientFlag.MULTI_STATEMENTS, ClientFlag.MULTI_RESULTS], **tls,
    ) as conn:
        with conn.cursor() as cursor, conn.cursor(prepared=True) as prepared:
            cursor.execute("CREATE TEMPORARY TABLE private_values (n INT) ENGINE=InnoDB")
            cursor.execute("SET @private_value = 42")
            prepared.execute("INSERT INTO private_values VALUES (%s)", (7,))
            conn.commit()
            prepared.execute("INSERT INTO private_values VALUES (%s)", (8,))
            conn.rollback()
            cursor.execute("SELECT n FROM private_values; SELECT @private_value")
            assert cursor.fetchall() == [(7,)]
            assert cursor.nextset()
            assert cursor.fetchall() == [(42,)]
            assert not cursor.nextset()
            prepared.execute("SELECT * FROM fixture_values WHERE id > %s ORDER BY id", (0,))
            rows = [(i, time, number, json.loads(data), blob, null)
                    for i, time, number, data, blob, null in prepared.fetchall()]
            return snapshot(rows)


def orm(port, user, password, ca):
    tls = dict(ssl_ca=ca, ssl_verify_cert=True, ssl_verify_identity=True) if ca else dict(ssl_disabled=True)
    engine = create_engine(
        URL.create("mysql+pymysql", username=user, password=password, host="127.0.0.1",
                   port=port, database="veilway_fixture"),
        connect_args={"connect_timeout": 5, **tls}, pool_size=1, max_overflow=0,
    )
    try:
        with Session(engine) as session:
            identity = session.scalar(text("SELECT CONNECTION_ID()"))
            session.execute(text("CREATE TEMPORARY TABLE private_values (n INT) ENGINE=InnoDB"))
            session.execute(text("SET @private_value = 42"))
            session.execute(text("INSERT INTO private_values VALUES (:n)"), {"n": 7})
            session.commit()
            session.execute(text("INSERT INTO private_values VALUES (:n)"), {"n": 8})
            session.rollback()
        with Session(engine) as session:
            assert session.scalar(text("SELECT CONNECTION_ID()")) == identity
            assert session.scalar(text("SELECT @private_value")) == 42
            assert session.scalars(text("SELECT n FROM private_values")).all() == [7]
            records = session.scalars(select(FixtureValue).where(FixtureValue.id > 0).order_by(FixtureValue.id)).all()
            return snapshot([(r.id, r.time_value, r.decimal_value, r.json_value, r.binary_value, r.null_value)
                             for r in records])
    finally:
        engine.dispose()


direct, tunnel, ca = sys.argv[1:]
for driver in (connector, orm):
    expected = driver(int(direct), "veilway_fixture", os.environ["VEILWAY_TEST_MYSQL_PASSWORD"], ca)
    assert driver(int(tunnel), "veilway", os.environ["VEILWAY_TEST_TUNNEL_PASSWORD"], None) == expected
    print(f"PASS: {driver.__name__} transactions, session state and typed rows")
