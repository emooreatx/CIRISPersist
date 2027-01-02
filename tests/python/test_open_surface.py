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


def _somebody_elses(tmp_path):
    """A file of SQLite that Persist did not make, and its bytes."""
    db = tmp_path / "other.db"
    c = sqlite3.connect(db)
    c.execute("CREATE TABLE tasks (id TEXT)")
    c.execute("INSERT INTO tasks VALUES ('mine')")
    c.commit()
    c.close()
    return db, db.read_bytes()


def test_a_file_persist_did_not_create_is_refused(tmp_path) -> None:
    db, before = _somebody_elses(tmp_path)
    try:
        eng = _open(f"sqlite:///{db}")
    except ValueError as e:
        pytest.skip(str(e))
    except RuntimeError as e:
        assert "persist did not create" in str(e)
    else:
        pytest.fail(f"opened: {eng}")
    assert db.read_bytes() == before


def test_a_move_that_is_refused_opens_no_empty_store(tmp_path) -> None:
    """The new store's own address. An empty store in the place of the old one would be: all is gone."""
    db, before = _somebody_elses(tmp_path)
    for _ in range(2):
        with pytest.raises(RuntimeError, match="the older store was not moved: .*persist did not create"):
            _ceg(f"ceg://{db}.ceg")
        assert db.read_bytes() == before
        assert ciris_persist.move_under_way() is None
    # with that file out of the way the same address opens
    db.rename(tmp_path / "aside")
    assert _ceg(f"ceg://{db}.ceg").is_closed is False


def test_a_panic_in_a_move_is_an_error_that_can_be_caught(tmp_path, monkeypatch) -> None:
    """``PanicException`` is no ``Exception``: a host that opens in a thread and catches ``Exception`` would hear nothing."""
    db, _ = _somebody_elses(tmp_path)
    monkeypatch.setenv("CIRIS_MOVE_PANICS_AT", "the old file is read")
    with pytest.raises(Exception) as caught:
        _ceg(f"ceg://{db}.ceg")
    if "persist did not create" in str(caught.value):
        pytest.skip("only a wheel for tests has a place to panic at")
    assert type(caught.value) is ciris_persist.LensQueryError
    assert "rust_panic: a test's panic in the move" in str(caught.value)
    # it holds nothing: the next open goes its way
    assert ciris_persist.move_under_way() is None
    monkeypatch.delenv("CIRIS_MOVE_PANICS_AT")
    with pytest.raises(RuntimeError, match="persist did not create"):
        _ceg(f"ceg://{db}.ceg")


def test_what_this_store_has_not_is_permanent(tmp_path) -> None:
    """A host asks again after ``Transient``, and here that would go on for ever."""
    eng = _ceg(f"ceg://{tmp_path / 'node.ceg'}")
    calls = [
        ("task_get", "t"), ("thought_get", "t"), ("correlation_get", "c"), ("ticket_get", "t"), ("deferral_get", "m"),
        ("secrets_get_service_stats",), ("audit_next_chain_position", "ten"),
    ]
    said = []
    for name, *args in calls:
        try:
            getattr(eng, name)(*args)
        except Exception as e:
            if "not yet" in str(e) or "keeps no" in str(e):
                said.append((name, type(e)))
    if not said:
        pytest.skip("this store has all of them")
    assert {kind for _, kind in said} == {ciris_persist.Permanent}, said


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
            far = ciris_persist.move_under_way()
            if far is not None and far not in said:
                said.append(far)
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
    assert all(set(far) == {"step", "done", "whole", "text"} for far in said), said
    last = {far["step"]: far for far in said}
    records = last["records"]
    assert 0 < records["done"] <= records["whole"] and records["whole"] >= 1500, said
    assert records["text"] == f"{records['done']} of {records['whole']} other records are moved"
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


def test_the_start_of_an_engine_lets_other_threads_go_on(tmp_path) -> None:
    """Behind the open the engine puts the genesis, with all its signatures. Who held the GIL there would stop a window that shows
    "starting". Measured: the longest time another thread stood still, in the best of five opens."""
    _in_a_child(
        """
        import time
        stood = []
        for n in range(5):
            over, longest = threading.Event(), [0.0]
            def ticks():
                last = time.perf_counter()
                while not over.is_set():
                    time.sleep(0.0002)
                    now = time.perf_counter()
                    longest[0] = max(longest[0], now - last)
                    last = now
            t = threading.Thread(target=ticks)
            t.start()
            began = time.perf_counter()
            e = cp.Engine(dsn=f"{dsn}{n}", signing_key_id="k")
            took = time.perf_counter() - began
            over.set(); t.join()
            e.close(force=True); del e
            cp.reset_engine(); cp.engine_teardown_wait()
            stood.append((longest[0], took))
        print("STOOD", [(round(a * 1000, 1), round(b * 1000, 1)) for a, b in stood])
        assert min(a for a, _ in stood) < LIMIT, stood
        """.replace("LIMIT", "0.02"),
        tmp_path,
    )
