# 검증 매트릭스

표의 숫자는 `python scripts/verify_matrix.py --write` 가 `pytest --collect-only` 로 센 **실제 테스트 수**입니다.
테스트는 `python -m pytest` 로 돌리고, 인터넷 없이 저장소에 든 데이터만 씁니다. PostgreSQL 테스트 11개는 `OTAI_TEST_PG` 가 없으면 건너뜁니다.

> 2026-12 에 테스트 묶음을 새로 개편했습니다. ADR 본문에 나오는 테스트·검증 스크립트 이름(`tests/…`, `scripts/check_*.py` 등)은 개편 전 이름입니다.

<!-- matrix:start -->
| 테스트 파일 | 주장 유형 | 개수 | 근거 |
|---|---|---:|---|
| `tests/test_support.py` | **기반** | 3 | 밀폐 작업 폴더·CLI 실행 도구가 의도대로 동작한다 |
| `tests/test_golden_cli.py` | **골든** | 70 | 명령 출력이 바뀌면 알린다 — 맞다는 증거는 아니다 |
| `tests/test_golden_api.py` | **골든** | 23 | 화면이 쓰는 API 응답이 바뀌면 알린다 |
| `tests/test_invariants.py` | **불변량** | 93 | False safe 0 · 삼진 논리 · 재현성 · append-only · 안전 하한 (README) |
| `tests/test_goldset.py` | **정확도** | 42 | 정답이 권고문 원문에서 파생된다 (ADR-006) |
| `tests/test_version_conventions.py` | **관례** | 4 | 권고문이 아니라 versions.py 의 버전 정규화 관례를 굳힌다 — 정확도 주장 아님 |
| `tests/test_adversarial.py` | **정확도** | 22 | '거부되어야 한다' 의 정답이 객관적이다 (ADR-020) |
| `tests/test_known_defects.py` | **알려진 결함** | 21 | 올바른 동작 기준 — 고칠 때까지 strict xfail (대조군·목록 검사 3개 포함) |
| `tests/test_web_routing.py` | **회귀** | 3 | 화면 빌드가 생기거나 없어도 첫 화면이 순환하지 않는다 |
| `tests/test_postgres.py` | **불변량** | 11 | PostgreSQL 에서도 append-only (ADR-027) — OTAI_TEST_PG 필요 |
| | **합계** | **292** | |
<!-- matrix:end -->

## 무엇을 주장하는가

- **정확도를 주장하는 것**: 적용성 판정(`test_goldset.py`)과 적대적 입력 거부(`test_adversarial.py`). 버전 정규화 관례(`test_version_conventions.py`)는 정확도로 세지 않는다.
  둘 다 정답이 **외부에서 객관적으로 주어진다** — 전자는 권고문에서 파생되고(ADR-006), 후자는
  "이 입력은 거부되어야 한다" 가 논쟁의 여지가 없다(ADR-020).
- **불변량**(`test_invariants.py`): README 의 '설계에서 양보하지 않은 것' — 모르는 것을 안전으로 쓰지 않음,
  미상을 거짓으로 접지 않음, 같은 입력은 같은 바이트, 기록은 덮어쓰지 않음, 강제규칙은 내려가지 않음.
- **골든**(`test_golden_*.py`): 지금 출력을 `tests/golden/` 에 굳혀 두고 바뀌면 알린다.
  **맞다는 증거가 아니다** — 바뀌었다는 신호일 뿐이다.
- **주장하지 않는 것**: 우선순위와 경로 탐지의 정확도. 검증은 규칙 발화·불변량·시나리오까지다.
  **정답 집합이 없다** — 전문가 합의 골드셋이 없고(ADR-008), 실제 트래픽에서 나온 토폴로지
  (4SICS 2015)는 공장이 아니라 컨퍼런스 시연 랩이다(ADR-013/048).

## 알려진 결함

`tests/known_defects.py` 에 있습니다. 각 결함은 **올바른 동작**을 검사하는 테스트에 strict xfail 로
붙어 있고, 고치면 그 테스트가 통과하면서 표시를 지우라고 알려 줍니다.

지금 열린 결함 가운데 **F1·F3·F6** 은 위 불변량(모르는 것을 안전으로 쓰지 않음 · 강제규칙은 내려가지 않음 ·
기록은 덮어쓰지 않음)을, **F2** 는 '그 시점에 알려져 있던 것만으로 판정한다'(ADR-037)를 명령줄 `queue`·`report` 에서,
**F4·F5** 는 위험 입력 거부를, **F7** 은 '설정값만으로 확인에 도달하지 않는다'(ADR-038)를 `method: "project"` 에서, **F8** 은 'OS 와 무관하게 같은 바이트' 를 Windows 의 `render`·`topology` 파일에서 어깁니다. 고칠 때까지 그 경로에서는
해당 약속이 성립하지 않습니다 — 결함마다 어느 경로인지는 `tests/known_defects.py` 의 설명에 있습니다.

## 아직 테스트가 없는 영역

| 영역 | 모듈 | 이유 |
|---|---|---|
| 캡처(pcap·pcapng) 입력 | `otai/capture.py` | 저장소에 샘플 캡처가 없다 |
| Zeek·ICSNPP 로그 | `otai/zeeklog.py` | 저장소에 샘플 로그가 없다 |
| 엔지니어링 프로젝트 파일 | `otai/projectfile.py` | 저장소에 샘플 파일이 없다 |
| 엑셀 자산대장 | `otai/xlsxread.py` | 저장소에 샘플 엑셀이 없다 (CSV 는 골든에 있다) |
| 대화형 입력 | `otai/ask.py` · `otai/askpage.py` · `otai/server.py` | 이번 범위 밖 |
| 사전 필터 전수 확인 (177만 쌍) | `otai/identity.py` | 대량 권고문 묶음(CISA OT CSAF 약 1,300건)이 저장소에 없다 — `scripts/fetch_advisories.py --bulk` 로 받는다. 방법은 ADR-030 |
| 그 밖의 CLI 명령 | `merge` · `split` · `lineage` · `policy` · `audit` · `keygen` | 이번 범위 밖 |
| 화면 | `frontend/` | CI 에서 타입 검사·빌드만 확인한다 |

## 알려진 한계

- 골드셋 규모가 기획서 표 39 권장(20제품군·300자산·1,000쌍)에 못 미친다. 현재 자산 픽스처 12개, 판정 24쌍.
- **자산은 전부 합성이다.** 실제 제품 식별자에 앵커하되 장비는 실재하지 않는다.
- 토폴로지는 둘이다 — 합성 골드셋(Purdue/62443 구조)과 **실제 캡처에서 나온 것**(4SICS 2015).
  후자도 공장이 아니라 시연 랩이고, Purdue 레벨·구역은 사람이 **선언**한 값이다(ADR-047). 공정 영향·정비 가능성은 합성이다.
- 인증·RBAC 이 없다. 감사 로그의 `actor` 는 인증되지 않은 주장이다(ADR-019).
- NVD·EPSS 는 의도적 미구현이다(ADR-022).
