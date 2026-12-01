"""알려진 결함 — 테스트를 다시 세우며 찾은 것 (2026-12-01).

각 항목은 **올바른 동작**을 검사하는 테스트에 strict xfail 로 붙는다. 고치면 그 테스트가
통과(XPASS)하고, strict 라서 그때 실패로 알린다 → 표시를 지우고 이 표에서도 지운다.
0.5단계에서 전부 고친다. 이 표가 비기 전에는 화면 단계로 넘어가지 않는다.
"""
import pytest

KNOWN_DEFECTS = {
    "F1": "site.py 가 conduits_complete 를 bool() 로 읽어 문자열 \"false\" 를 참으로 본다 → 도달성 '아니오' (false safe)",
    "F2": "CLI queue·report 가 KEV 를 기준 시점으로 거르지 않는다 (웹 API 만 kev_at 으로 거른다)",
    "F3": "정책이 강제규칙 하한을 낮추거나 임계값으로 발화를 끌 수 있다 (README '안전 하한')",
    "F4": "보고서 CSV·xlsx 와 /api/actions.csv 가 수식 문자를 소독하지 않는다",
    "F5": "zip 이 아니거나 크기를 속인 입력에서 BadZipFile 이 새고 빈 파일이 남는다",
    "F6": "SQLite INSERT OR REPLACE 로 append-only 판정 기록을 덮어쓸 수 있다",
    "F7": "method \"project\" 가 설정값(CLAIMED_METHODS)으로 다뤄지지 않는다",
    "F8": "render·topology 결과 파일이 Windows 에서 CRLF 로 저장된다",
    "F9": "render 가 --out 의 부모 폴더를 만들지 않는다 (다른 쓰기 명령은 만든다)",
}


def known_defect(fid: str, *, condition: bool = True):
    """올바른 동작을 검사하는 테스트에 붙인다. AssertionError 로 실패할 때만 '알려진 결함' 으로 친다."""
    return pytest.mark.xfail(condition, reason=f"{fid}: {KNOWN_DEFECTS[fid]} — 0.5단계에서 반드시 고친다",
                             strict=True, raises=AssertionError)
