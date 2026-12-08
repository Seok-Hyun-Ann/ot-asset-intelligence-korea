"""버전 정규화 관례 — 정확도 주장이 아니다.

권고문 문장이 아니라 `otai/versions.py` 의 관례(0 채움 `_pad` · `V` 접두 제거)를 굳힌다.
`<=48` 에 대한 `48.1` 은 영향 범위 끝(48)과 수정 버전(49) 사이에 있다 — 지금 관례는 '범위 밖'(FALSE) 이다.
"""
import pytest

from otai.logic import Tri

CONVENTION_CASES = [
    ("<=48", "V48", Tri.TRUE),
    ("<=48", "48.0", Tri.TRUE),
    ("<=48", "48.1", Tri.FALSE),
    ("vers:intdot/<3.1.6", "3.1", Tri.TRUE),
]


@pytest.mark.parametrize("rng,version,expected", CONVENTION_CASES)
def test_version_conventions(rng, version, expected):
    from otai.versions import in_range, parse_range
    assert in_range(version, parse_range(rng)) is expected
