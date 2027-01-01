"""CIRISPersist#1389 — how ``Engine(...)`` opens a store, and what it says when it refuses.

Hosts look for parts of a refusal's sentence (CIRISAgent: ``persist did not create``), so the whole sentence has to reach
Python, in a ``RuntimeError``; an address this build cannot open is a ``ValueError``.
"""
from __future__ import annotations

import json
import sqlite3
import subprocess
import sys
import textwrap
import threading
import time

import pytest

import ciris_persist


@pytest.fixture(autouse=True)
def _no_engine_before_or_after():
    ciris_persist.reset_engine()
    yield
    ciris_persist.reset_engine()


def _open(dsn: str, key: str = "open-surface") -> "ciris_persist.Engine":
    return ciris_persist.Engine(dsn=dsn, signing_key_id=key)


def _ceg(dsn: str) -> "ciris_persist.Engine":
    try:
        return _open(dsn)
    except ValueError as e:
        if "`ceg`" in str(e) and "feature" in str(e):
            pytest.skip("wheel built without the new store")
        raise


def test_no_move_is_under_way() -> None:
    assert ciris_persist.move_under_way() is None


def test_an_unknown_address_is_a_value_error() -> None:
    with pytest.raises(ValueError, match="unrecognized dsn scheme: \"nonsense://x\""):
        _open("nonsense://x")


def test_a_folder_opens_closes_and_opens_again(engine_factory, tmp_path) -> None:
    """What this node wrote is there again. The genesis alone would prove nothing: every new folder has it."""
    dsn = f"ceg://{tmp_path / 'node.ceg'}"

    def open_it() -> "ciris_persist.Engine":
        try:
            return engine_factory("again", 0x41, dsn=dsn)
        except ValueError as e:
            if "`ceg`" in str(e) and "feature" in str(e):
                pytest.skip("wheel built without the new store")
            raise

    eng = open_it()
    genesis = eng.edition2_statements_since(None, 1000)
    eng.register_self_federation_key("node")
    held = eng.edition2_statements_since(None, 1000)
    assert len(held) > len(genesis) > 0
    eng.close(force=True)
    del eng
    ciris_persist.reset_engine()
    ciris_persist.engine_teardown_wait()
    assert open_it().edition2_statements_since(None, 1000) == held


def test_what_the_store_says_reaches_python_whole(tmp_path) -> None:
    """A folder that cannot be made, for a file is in its way."""
    (tmp_path / "file").write_text("not a folder")
    with pytest.raises(RuntimeError, match=r"^open: store: backend: .+ \(os error \d+\)$"):
        _ceg(f"ceg://{tmp_path / 'file' / 'node.ceg'}")
    # the refused open holds nothing: another one goes through
    assert _open("sqlite::memory:").is_closed is False


def test_a_file_persist_did_not_create_is_refused(tmp_path) -> None:
    db = tmp_path / "other.db"
    with sqlite3.connect(db) as c:
        c.execute("CREATE TABLE tasks (id TEXT)")
    c.close()
    try:
        eng = _open(f"sqlite:///{db}")
    except ValueError as e:
        pytest.skip(str(e))
    except RuntimeError as e:
        assert "persist did not create" in str(e)
    else:
        # `ceg-under-test`: the address opens a folder beside the file, and the file is not looked at
        del eng
        assert (tmp_path / "other.db.ceg").is_dir()
    with sqlite3.connect(db) as c:
        assert c.execute("SELECT count(*) FROM sqlite_master").fetchone() == (1,)
    c.close()


def test_a_store_of_sqlite_is_moved_while_another_thread_asks_how_far_it_is(engine_factory, tmp_path) -> None:
    old = tmp_path / "node.db"
    eng = engine_factory("moved", 0x61, dsn=f"sqlite:///{old}")
    if not old.is_file():
        pytest.skip("this wheel opens the new store for an address of SQLite")
    eng.register_self_federation_key("node")
    at = "2027-01-01T00:00:00.000000Z"
    for n in range(1500):
        cert = dict(wa_id=f"wa-{n}", name="N", role="observer", pubkey="pk", jwt_kid=f"kid-{n}", scopes=["read"], created=at)
        eng.wa_cert_upsert(json.dumps(cert))
    held = {st for _, st in eng.edition2_statements_since(None, 1000)}
    eng.close(force=True)
    del eng
    ciris_persist.reset_engine()
    ciris_persist.engine_teardown_wait()

    said, over = [], threading.Event()

    def asks() -> None:
        while not over.is_set():
            line = ciris_persist.move_under_way()
            if line is not None and line not in said:
                said.append(line)
            time.sleep(0.0005)

    asker = threading.Thread(target=asks)
    asker.start()
    try:
        eng = engine_factory("moved", 0x61, dsn=f"ceg://{old}.ceg")
    except ValueError as e:
        if "`ceg`" in str(e) and "feature" in str(e):
            pytest.skip("wheel built without the new store")
        raise
    finally:
        over.set()
        asker.join()
    assert any(" are moved" in line for line in said), said
    assert ciris_persist.move_under_way() is None
    assert {st for _, st in eng.edition2_statements_since(None, 1000)} == held
    assert len(json.loads(eng.wa_cert_list_by_role("observer", 10000))) == 1500
    assert json.loads(eng.wa_cert_get_by_kid("kid-7"))["wa_id"] == "wa-7"


def _in_a_child(body: str, folder) -> None:
    """Run ``body`` in a process of its own, for a thread that waits with the GIL stops every other one: the test's too."""
    head = "import sys, threading, ciris_persist as cp\ndsn = sys.argv[1]\n"
    child = [sys.executable, "-c", head + textwrap.dedent(body), f"sqlite:///{folder / 'two.db'}"]
    try:
        ran = subprocess.run(child, timeout=60, capture_output=True, text=True)
    except subprocess.TimeoutExpired:
        pytest.fail("the process stands still: a thread waits for an open and holds the GIL")
    assert ran.returncode == 0, ran.stderr


def test_threads_that_open_at_once_get_one_engine(tmp_path) -> None:
    _in_a_child(
        """
        got, start = [], threading.Barrier(4)
        def opens():
            start.wait()
            got.append(cp.Engine(dsn=dsn, signing_key_id="k"))
        threads = [threading.Thread(target=opens) for _ in range(4)]
        for t in threads: t.start()
        for t in threads: t.join()
        assert len(got) == 4, got
        """,
        tmp_path,
    )


def test_an_old_handle_can_be_closed_while_another_thread_opens(tmp_path) -> None:
    _in_a_child(
        """
        old = cp.Engine(dsn=dsn, signing_key_id="k")
        for _ in range(5):
            old.close(force=True)
            got = []
            t = threading.Thread(target=lambda: got.append(cp.Engine(dsn=dsn, signing_key_id="k")))
            t.start()
            while t.is_alive():
                old.close(force=True)
            assert got and not got[0].is_closed
            old = got[0]
        """,
        tmp_path,
    )
