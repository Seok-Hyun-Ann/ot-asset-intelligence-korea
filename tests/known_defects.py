"""알려진 결함 — 고치기 전까지 **올바른 동작**을 검사하는 테스트에 strict xfail 로 붙는다.

0단계(2026-12-01)와 0.5단계에서 찾은 F1~F24 는 0.5단계에서 전부 고쳤다 (ADR-052) — 그 테스트는
test_defect_regressions.py(F10 은 test_invariants.py)에 회귀 테스트로 남았다. 지금 이 표의 F25~F40 은 0.5단계를 마무리하며 찾은 것이고,
사용자 결정(2026-12-02)대로 다음 묶음(0.5b)에서 전부 고친다. 이 표가 비기 전에는 화면 단계(1단계)로 넘어가지 않는다.

고치면 그 테스트가 통과(XPASS)하고, strict 라서 그때 실패로 알린다 → 표시를 지우고 이 표에서도 지운다.
표와 표시가 어긋나면 test_known_defects.py 의 첫 테스트가 알린다. 고친 결함의 테스트는 지우지 않는다.
"""
import pytest

KNOWN_DEFECTS = {
    "F25": "우선순위 지문(priority_input_hash)이 등급을 가르는 입력 일부를 담지 않는다 — 자산의 안전 중요도 · 수명주기 · "
           "통신 정보, source_conflict · lifecycle 인자만 바꾸면 지문은 같은데 등급이 바뀐다 (priority._priority_hash)",
    "F26": "웹의 행동 큐 · 자산별 판정이 우선순위 지문을 싣지 않는다 — 엔진의 판만 싣는다 "
           "(/api/actions · /api/assets/{id}/findings)",
    "F27": "감사 기록이 입력을 내용으로 적지 않는다 — 명령줄 import 는 원본 경로만, zeek 는 로그 폴더 경로만, "
           "controls 는 토폴로지를 있다/없다로만 (cli._audit)",
    "F28": "보고서(HTML · CSV · XLSX)가 정책의 판을 '규칙 버전' 이라고 적고 규칙의 판(RULE_VERSION)은 싣지 않는다 "
           "(report_html · report_xlsx)",
    "F29": "등급을 내는 출력 여섯이 엔진의 판을 싣지 않는다 — 마인드맵 · /api/decisions/preview · policy preview · "
           "ask 서버 · scripts/demo.py · scripts/inventory.py",
    "F30": "같은 연결을 두 번 지나야 닿는 길의 이유가 'max_hops 를 올려도 확인되지 않는다' 고 단정한다 — "
           "두 번 지나지 않는 더 긴 길이 있으면 거짓이다 (paths.evaluate_reachability)",
    "F31": "모양이 틀린 입력(키 없음 · 목록 대신 글자 · 최상위가 목록)이 한 줄 입력 오류가 아니라 추적 출력으로 나온다 "
           "(토폴로지 · 자산 · 권고문 · KEV · 사이트 프로파일 읽기)",
    "F32": "없는 입력 파일이 한 줄 입력 오류가 아니라 FileNotFoundError 추적 출력으로 나온다 "
           "(--topology · --asset · --advisory · --kev · --site)",
    "F33": "읽을 수 없는 값을 말없이 받아 종료 코드 0 으로 지나간다 (paths --as-of banana · 엣지 valid_from \"soon\" · "
           "tracking 없는 권고문 · site 키 없는 사이트 프로파일)",
    "F34": "웹 CSV 가져오기의 mapping 이 '열 이름 → 필드' 표가 아니면 400 이 아니라 500 이다 (POST /api/assets/import)",
    "F35": "README 의 project --apply 예시가 실제 장비를 커밋된 예시 폴더(fixtures/assets)에 쓴다 (README.md)",
    "F36": "저장소의 문이 엔진이 읽지 못하는 잎 값(숫자 lifecycle_status)을 받는다 — 받은 뒤 행동 큐 · 노출 목록이 "
           "503 이 된다 (Repo.put · POST /api/assets)",
    "F37": "전수 계산이 자산별 단계 뒤(강제규칙 짝짓기)에서 실패하면 503 이 어느 자산인지 말하지 못한다 (웹의 전수 계산)",
    "F38": "scripts/inventory.py 가 읽지 못하는 저장된 행을 실제 자산으로 세고 판정 단계에서 추적 출력으로 멈춘다",
    "F39": "scripts/inventory.py 가 승인된 정책을 명령을 돌린 폴더의 ./data 가 아니라 스크립트가 놓인 저장소의 data 에서 읽는다",
    "F40": "web --seed 에 자산 파일이 하나도 없는 폴더를 주면 '자산 0건' 으로 빈 저장소의 서버를 띄운다 (Repo.import_dirs)",
}


def known_defect(fid: str, *, condition: bool = True):
    """올바른 동작을 검사하는 테스트에 붙인다. AssertionError 로 실패할 때만 '알려진 결함' 으로 친다."""
    return pytest.mark.xfail(condition, reason=f"{fid}: {KNOWN_DEFECTS[fid]} — 반드시 고친다",
                             strict=True, raises=AssertionError)
