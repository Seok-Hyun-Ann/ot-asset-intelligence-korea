"""① API 골든 — 화면이 쓰는 API 응답을 tests/golden/api 와 비교한다.

응답 안의 `seconds`(처리 시간, perf_counter)만 0.0 으로 바꾼다. 나머지는 그대로다.
"""
import json

import pytest

from support import API_GETS


def zero_seconds(obj):
    if isinstance(obj, dict):
        return {k: (0.0 if k == "seconds" else zero_seconds(v)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [zero_seconds(v) for v in obj]
    return obj


def as_golden(obj) -> bytes:
    return json.dumps(zero_seconds(obj), ensure_ascii=False, indent=1, sort_keys=True).encode("utf-8")


@pytest.mark.parametrize("name,url", API_GETS, ids=[g[0] for g in API_GETS])
def test_get(client, golden, name, url):
    r = client.get(url)
    assert r.status_code == 200, r.text
    golden(f"api/{name}.json", as_golden(r.json()))


def test_actions_csv(client, golden):
    r = client.get("/api/actions.csv")
    assert r.status_code == 200
    assert r.headers["content-disposition"] == 'attachment; filename="otai-actions-2026-09-11.csv"'
    golden("api/actions.csv", r.content)       # BOM·CRLF 그대로


def test_decisions_preview(client, golden):
    r = client.post("/api/decisions/preview", json={})
    assert r.status_code == 200, r.text
    golden("api/decisions-preview.json", as_golden(r.json()))


@pytest.mark.parametrize("url", ["/api/assets/no-such-asset", "/api/evidence/compare/1"])
def test_not_found(client, url):
    assert client.get(url).status_code == 404
