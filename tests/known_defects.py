"""알려진 결함 — 고치기 전까지 **올바른 동작**을 검사하는 테스트에 strict xfail 로 붙는다.

0단계(2026-12-01)와 0.5단계에서 찾아 고친 결함(F1~F24 · 그 뒤의 F30 · F36 · F37 · F41~F52)의 테스트는 test_defect_regressions.py
(F10 은 test_invariants.py)에 회귀 테스트로 남았다 (ADR-052). 지금 이 표에 있는 것은 **아직 고치지 않은 것**이다 — 0.5단계를
마무리하며 찾은 F25~F40 가운데 남은 13개와, 0.5단계를 실행 · 검토하며 찾아 2026-12-08 에 올린 F53~F85 의 33개. 2026-12-08
사용자 결정으로 이것들을 다 고치기 전에 공개했고, 공개한 뒤 하나씩 고친다.

화면 단계(1단계)는 거짓 안전 아홉 개를 고친 뒤 시작한다 — 이 표의 F53 · F55 · F56 · F57 · F58 · F59 · F85 와 ADR-052
'테스트로 올리지 못한 열린 것' (가) 12 · 13(테스트로 아직 올리지 않은 둘). 나머지는 1단계와 함께 고친다.

고치면 그 테스트가 통과(XPASS)하고, strict 라서 그때 실패로 알린다 → 표시를 지우고 이 표에서도 지운다.
표와 표시가 어긋나면 test_known_defects.py 의 첫 테스트가 알린다. 고친 결함의 테스트는 지우지 않는다.
"""
import pytest

KNOWN_DEFECTS = {
    "F25": "우선순위 지문(priority_input_hash)이 등급을 가르는 입력 일부를 담지 않는다 — 자산의 안전 중요도 · 수명주기 · "
           "통신 정보, source_conflict · lifecycle 인자만 바꾸면 지문은 같은데 등급이 바뀐다 (priority._priority_hash)",
    "F26": "웹의 행동 큐 · 자산별 판정이 우선순위 지문을 싣지 않는다 — 엔진의 판만 싣는다 "
           "(/api/actions · /api/assets/{id}/findings)",
    "F27": "감사 기록이 입력을 내용으로 적지 않는다 — 명령줄 import 는 원본 경로만, zeek 는 로그 폴더 경로와 행 수만, "
           "controls 는 토폴로지를 있다/없다로만 (cli._audit)",
    "F28": "보고서(HTML · CSV · XLSX)가 정책의 판을 '규칙 버전' 이라고 적고 규칙의 판(RULE_VERSION)은 싣지 않는다 "
           "(report_html · report_xlsx)",
    "F29": "등급을 내는 출력 여섯이 엔진의 판을 싣지 않는다 — 마인드맵 · /api/decisions/preview · policy preview · "
           "ask 서버 · scripts/demo.py · scripts/inventory.py",
    "F31": "모양이 틀린 입력(키 없음 · 목록 대신 글자 · 최상위가 목록)이 한 줄 입력 오류가 아니라 추적 출력으로 나온다 "
           "(토폴로지 · 자산 · 권고문 · KEV · 사이트 프로파일 읽기)",
    "F32": "없는 입력 파일이 한 줄 입력 오류가 아니라 FileNotFoundError 추적 출력으로 나온다 "
           "(--topology · --asset · --advisory · --kev · --site)",
    "F33": "읽을 수 없는 값을 말없이 받아 종료 코드 0 으로 지나간다 (엣지 근거의 observed_at \"soon\" · "
           "tracking 없는 권고문 · site 키 없는 사이트 프로파일)",
    "F34": "웹 CSV 가져오기의 mapping 이 '열 이름 → 필드' 표가 아니면 400 이 아니라 500 이다 (POST /api/assets/import)",
    "F35": "README 의 project --apply 예시가 실제 장비를 커밋된 예시 폴더(fixtures/assets)에 쓴다 (README.md)",
    "F38": "scripts/inventory.py 가 읽지 못하는 저장된 행을 실제 자산으로 세고 판정 단계에서 추적 출력으로 멈춘다",
    "F39": "scripts/inventory.py 가 승인된 정책을 명령을 돌린 폴더의 ./data 가 아니라 스크립트가 놓인 저장소의 data 에서 읽는다",
    "F40": "web --seed 에 자산 파일이 하나도 없는 폴더를 주면 '자산 0건' 으로 빈 저장소의 서버를 띄운다 (Repo.import_dirs)",
    "F53": "(거짓 안전) 한 CVE 의 known_not_affected 선언이 같은 권고문의 다른 CVE 의 영향 범위를 이긴다 — 영향 범위 안의 "
           "버전이 '비영향 확인' 이 된다 (applicability._vex_status)",
    "F54": "'비영향 확인' 카드가 \"비영향 확인으로 쓰지 않습니다\" 라는 문장 · 빠진 칸 · 질문을 그대로 싣는다 — "
           "known_not_affected 선언 + 범위 끝과 수정 버전 사이의 버전 (applicability.decide_applicability)",
    "F55": "(거짓 안전) 안전 중요도를 모르는 노드(칸 없음 · null · \"unknown\" · \"medium\")를 H02 가 '안전 중요 자산이 아니다' 로 "
           "읽어 꺼진다 (priority._reaches_critical)",
    "F56": "(거짓 안전) 사이트 프로파일의 구역에 is_critical 을 적지 않으면 그 구역의 장비 노드가 '안전 중요 아님'(low)으로 "
           "적힌다 (site.load_site · from_assets)",
    "F57": "(거짓 안전) 일치한 제품마다 다른 부품을 견주는데 설정값 · 빈 확인 방법 · 신선도는 그 가운데 한 부품만 본다 — "
           "다른 부품의 버전이 설정값이어도 '비영향 확인' 이다 (applicability.is_claimed · deciding)",
    "F58": "(거짓 안전 쪽) current 가 가리키는 정책의 policy.json 이 없으면 말없이 기본 정책으로 판정한다 (policy.active_policy)",
    "F59": "(거짓 안전 쪽) 적어 준 --data 가 없는 폴더이거나 그 안의 정책 자리가 파일이면 말없이 기본 정책으로 판정한다 "
           "(cli._policy · policy.read_current)",
    "F60": "자산의 synthetic 을 bool() 로 읽는다 — 글자 \"false\" 가 참이 되어 '예시 지우기' 가 실제 자산을 지운다 "
           "(repo._row · POST /api/assets/purge-demo)",
    "F61": "요청의 apply 를 bool() 로 읽는다 — \"apply\": \"false\" 가 적용이 된다 "
           "(POST /api/assets/import · /api/assets/project-file)",
    "F62": "scripts/inventory.py 가 안전 하한을 어기는 승인된 정책에서 한 줄이 아니라 추적 출력으로 멈춘다",
    "F63": "Windows 에서 표준 오류를 파일 · 파이프로 받으면 이유 문장이 UTF-8 이 아니다 — 표준 출력만 UTF-8 로 감싼다 (cli.main)",
    "F64": "PostgreSQL 의 TRUNCATE 가 append-only 표를 비운다 — 옮겨 만든 트리거가 행 단위(UPDATE · DELETE)뿐이다 "
           "(db.translate_ddl · otai/ 는 TRUNCATE 를 보내지 않는다)",
    "F65": "실패한 번들 롤백이 감사 기록에 bundle_rolled_back 으로 남는다 — 실패 표시가 없다 (cli._cmd_bundle_rollback)",
    "F66": "진입점이 하나도 없는 토폴로지에서 웹의 공격 경로가 \"paths\": [] 를 search 표시 없이 낸다 — '경로 없음' 으로 읽힌다 "
           "(/api/graphs/attack-paths)",
    "F67": "주소의 확인 방법(network.addresses[].method)은 어휘 검사를 받지 않는다 — OCR · pcap · 오타가 그대로 저장된다 "
           "(model · repo.check_body)",
    "F68": "Repo() 가 열 때마다 DB 에 쓴다 — 쓸 수 없는(읽기 전용) 저장소는 읽으려고 열 수도 없다 (repo.Repo.__init__)",
    "F69": "POST /api/assets 가 저장 중의 모든 ValueError 를 400 으로 낸다 — 프로그램 결함이 입력 오류로 보인다 (api.create_asset)",
    "F70": "자산별 판정 목록이 상태 이름 순서로만 줄을 세운다 — 등급이 보류된 '정보 오래됨'(P0 · P1 · P?) 줄이 P3 후보 줄 아래로 "
           "간다 (/api/assets/{id}/findings · ask 서버)",
    "F71": "policy approve · preview 가 후보 정책을 거절할 때의 종료 코드가 까닭에 따라 다르다 — JSON 이 아니면 1, 그 밖은 2 "
           "(cli._cmd_policy)",
    "F72": "ask 의 저장이 같은 id 의 앞선 저장(사용자의 다른 장비)을 말없이 덮는다 (server.save_asset)",
    "F73": "zeek 의 감사 기록이 로그 폴더를 파이썬 목록의 표기로 적는다 — \"[WindowsPath('zlogs')]\" (cli._cmd_zeek)",
    "F74": "토폴로지 엣지의 port 가 글자면 한 줄 입력 오류가 아니라 TypeError 추적 출력이다 (topology.Edge.label)",
    "F75": "report 가 쓴 파일(CSV · HTML · XLSX)은 기준 시점 때문에 판정에 넣지 않은 권고문을 말하지 않는다 — 표준 오류의 한 줄에만 있다",
    "F76": "웹 CSV 가져오기의 mapping 이 한 열을 그릇(identity)에, 다른 열을 그 안의 칸(identity.model_raw)에 이으면 500 이다 "
           "(csvimport._set_path)",
    "F77": "명령줄의 import --apply · project --apply 가 중간에 실패하면 자산 파일 일부가 남는다 "
           "(csvimport.apply_report · cli._cmd_project)",
    "F78": "import 가 출력 폴더의 목록을 읽지 못하면 '이미 있는 자산이 없다' 로 읽고 있던 파일을 덮어쓴다 — Path.glob 이 오류를 삼킨다 "
           "(cli._cmd_import · csvimport.list_profiles)",
    "F79": "웹의 공격 경로 응답이 진입점에서 나갔다가 되돌아오는 경로를 다른 경로와 가르지 않는다 (/api/graphs/attack-paths)",
    "F80": "시점 비교가 계산 도중에 바뀐 정책을 섞어 쓴다 — 줄마다 정책을 다시 읽고 판은 잠금 밖에서 읽어, 응답이 말하는 정책의 "
           "판과 줄을 만든 정책이 다를 수 있다 (/api/timeline/diff)",
    "F81": "깨지거나 잘린 gzip Zeek 로그가 '읽지 못한 로그' 로 모이지 않고 EOFError · zlib.error · BadGzipFile 추적 출력으로 샌다 "
           "(zeeklog.scan_logs)",
    "F82": "dataclasses.replace 로 만든 토폴로지 사본이 원본의 인접 인덱스를 물려받는다 — 엣지를 뺀 사본이 뺀 엣지로 답한다 "
           "(topology.Topology · otai/ 안에 그렇게 쓰는 곳은 없다)",
    "F83": "정책 자리(<data>/policy)가 폴더가 아니라 파일이면 policy approve 가 FileExistsError 추적 출력으로 죽는다",
    "F84": "policy rollback 이 폴더 이름(id)이 그 안의 정책 내용의 지문인지 보지 않는다 — current 의 id 가 쓰이는 정책의 판과 "
           "달라진다 (policy.rollback)",
    "F85": "(거짓 안전) 통신 정보의 encrypted 가 참/거짓이 아니면(글자 \"false\" · 0) 평문도 미상도 아닌 것으로 읽혀 H02 가 꺼진다 "
           "— 저장소의 문도 받는다 (model.asset_from_dict · priority._plaintext_control_write)",
}


def known_defect(fid: str, *, condition: bool = True, strict: bool = True):
    """올바른 동작을 검사하는 테스트에 붙인다. AssertionError 로 실패할 때만 '알려진 결함' 으로 친다.
    `strict=False` 는 결함의 재현이 실행 환경(속도 — F80, Python 판 — F78)에 달린 테스트에만 쓴다 — 재현되지 않은 환경에서 통과해도
    실패로 알리지 않는다. 그래서 그 결함을 고쳐도 테스트가 알려 주지 않는다 — 고칠 때 표시와 표 항목을 손으로 지운다."""
    return pytest.mark.xfail(condition, reason=f"{fid}: {KNOWN_DEFECTS[fid]} — 반드시 고친다",
                             strict=strict, raises=AssertionError)
