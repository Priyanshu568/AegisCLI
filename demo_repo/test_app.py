import sqlite3
import pytest
from app import get_user


@pytest.fixture
def conn():
    c = sqlite3.connect(":memory:")
    c.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT)")
    c.execute("INSERT INTO users (username) VALUES ('alice')")
    return c


def test_finds_user(conn):
    assert get_user(conn, "alice") == (1, "alice")


def test_missing_user(conn):
    assert get_user(conn, "bob") is None


def test_sql_injection_blocked(conn):  # red before the patch, green after
    assert get_user(conn, "' OR '1'='1") is None
