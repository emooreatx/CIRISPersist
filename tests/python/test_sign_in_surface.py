"""The certificates and the revoked service tokens of a host, on each store this wheel has."""
from __future__ import annotations

import json

import pytest

import ciris_persist

T = "2027-01-01T00:00:%02d.123456Z"


@pytest.fixture(params=["sqlite::memory:", "ceg::memory:"])
def eng(request, engine_factory):
    try:
        engine = engine_factory("sign-in", 0x51, dsn=request.param)
    except ValueError as e:
        if "`ceg`" in str(e) and "feature" in str(e):
            pytest.skip("wheel built without the new store")
        raise
    yield engine
    engine.close(force=True)


def _cert(wa_id: str, /, **more: object) -> dict[str, object]:
    cert = {
        "wa_id": wa_id,
        "name": "N",
        "role": "observer",
        "pubkey": "pk",
        "jwt_kid": f"kid-{wa_id}",
        "scopes": ["read"],
        "created": T % 1,
        "oauth_provider": "g",
        "oauth_external_id": f"x-{wa_id}",
    }
    return {**cert, **more}


def _put(eng, wa_id: str, /, **more: object) -> None:
    eng.wa_cert_upsert(json.dumps(_cert(wa_id, **more)))


def _got(answer: str | None) -> dict[str, object]:
    assert answer is not None
    return json.loads(answer)


def test_a_certificate_is_found_by_each_of_its_names(eng) -> None:
    _put(eng, "wa-1")
    whole = _got(eng.wa_cert_get("wa-1"))
    assert whole.items() >= _cert("wa-1").items()
    assert _got(eng.wa_cert_get_by_kid("kid-wa-1")) == whole
    assert _got(eng.wa_cert_get_by_oauth("g", "x-wa-1")) == whole
    for none in (
        eng.wa_cert_get("wa-2"),
        eng.wa_cert_get_by_kid("wa-1"),
        eng.wa_cert_get_by_oauth("g", "wa-1"),
    ):
        assert none is None


def test_a_kid_has_one_certificate(eng) -> None:
    _put(eng, "wa-1")
    with pytest.raises(ciris_persist.Conflict):
        _put(eng, "wa-2", jwt_kid="kid-wa-1")
    with pytest.raises(ciris_persist.Conflict):
        _put(eng, "wa-2", parent_wa_id="wa-none")
    assert eng.wa_cert_get("wa-2") is None


def test_a_list_has_the_active_ones_of_a_role_the_newest_first(eng) -> None:
    for n, role in ((1, "observer"), (2, "observer"), (3, "authority"), (4, "observer")):
        _put(eng, f"wa-{n}", role=role, created=T % n)
    assert eng.wa_cert_set_active("wa-4", False) is True
    assert eng.wa_cert_set_active("wa-9", False) is False
    listed = [c["wa_id"] for c in json.loads(eng.wa_cert_list_by_role("observer", 10))]
    assert listed == ["wa-2", "wa-1"]
    assert len(json.loads(eng.wa_cert_list_by_role("observer", 1))) == 1


def test_the_last_login_is_kept_and_when_it_was_made_stays(eng) -> None:
    _put(eng, "wa-1")
    assert eng.wa_cert_update_last_login("wa-1", T % 9) is True
    assert eng.wa_cert_update_last_login("wa-9", T % 9) is False
    assert _got(eng.wa_cert_get("wa-1"))["last_login"] == T % 9
    _put(eng, "wa-1", name="M", created=T % 5)
    again = _got(eng.wa_cert_get("wa-1"))
    assert (again["name"], again["created"]) == ("M", T % 1)


def test_the_first_word_about_a_revoked_token_stays(eng) -> None:
    token = {"token_hash": "ab" * 32, "revoked_at": T % 1, "revoked_by": "me", "reason": "first"}
    assert json.loads(eng.service_token_revocation_list()) == []
    eng.service_token_revocation_record(json.dumps(token))
    eng.service_token_revocation_record(json.dumps({**token, "reason": "second"}))
    assert _got(eng.service_token_revocation_check("ab" * 32)) == token
    assert json.loads(eng.service_token_revocation_list()) == [token]
    assert eng.service_token_revocation_check("cd" * 32) is None
