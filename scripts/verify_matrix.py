# -*- coding: utf-8 -*-
"""docs/VERIFICATION.md 의 표를 **실제로 모인 테스트 수**로 만든다.

    python scripts/verify_matrix.py           # 표를 출력한다
    python scripts/verify_matrix.py --write   # docs/VERIFICATION.md 의 표 부분을 바꾼다

수는 손으로 세지 않는다 — `pytest --collect-only` 가 모은 테스트 ID 를 파일별로 센다.
"""
from __future__ import annotations

import argparse
import io
import os
import subprocess
import sys
from collections import Counter
from pathlib import Path

if hasattr(sys.stdout, "buffer"):
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", newline="\n")

ROOT = Path(__file__).resolve().parents[1]
DOC = ROOT / "docs" / "VERIFICATION.md"
START, END = "<!-- matrix:start -->", "<!-- matrix:end -->"

META = {   # 파일 → (주장 유형, 근거)
    "test_support.py": ("기반", "밀폐 작업 폴더·CLI 실행 도구가 의도대로 동작한다"),
    "test_golden_cli.py": ("골든", "명령 출력이 바뀌면 알린다 — 맞다는 증거는 아니다"),
    "test_golden_api.py": ("골든", "화면이 쓰는 API 응답이 바뀌면 알린다"),
    "test_invariants.py": ("불변량", "False safe 0 · 삼진 논리 · 재현성 · append-only · 안전 하한 (README)"),
    "test_goldset.py": ("정확도", "정답이 권고문 원문에서 파생된다 (ADR-006)"),
    "test_version_conventions.py": ("관례", "권고문이 아니라 versions.py 의 버전 정규화 관례를 굳힌다 — 정확도 주장 아님"),
    "test_adversarial.py": ("정확도", "'거부되어야 한다' 의 정답이 객관적이다 (ADR-020)"),
    "test_defect_regressions.py": ("회귀", "찾아 고친 결함 F1~F24 · F30 · F36 · F37 · F41~F52(F10 은 불변량에)와 O9~O13 이 그 테스트가 본 입력에서 되돌아오지 않는다 (ADR-052) — 대조군 포함"),
    "test_web_routing.py": ("회귀", "화면 빌드가 생기거나 없어도 첫 화면이 순환하지 않는다 · 시작 안내가 같은 기준을 쓴다 (O4)"),
    "test_known_defects.py": ("알려진 결함", "지금 열린 결함 46개(F25~F40 가운데 13 · F53~F85) — 올바른 동작 기준 · 0.5b 에서 고칠 때까지 strict xfail (결함마다 대조군 · 표와 문서의 검사 포함)"),
    "test_postgres.py": ("불변량", "PostgreSQL 에서도 append-only (ADR-027) · 웹앱의 행동 큐 건수 · 트랜잭션 · 잠금 · 변경 횟수 (F44 · F46) · 알려진 결함 F64 — OTAI_TEST_PG 필요"),
}


def collect() -> Counter:
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "--collect-only", "-q", "-o", "addopts=", "-p", "no:cacheprovider"],
        cwd=ROOT, capture_output=True, text=True, encoding="utf-8",
        env={**os.environ, "PYTHONUTF8": "1"})
    if proc.returncode != 0:
        sys.exit("테스트 수집 실패:\n" + proc.stdout + proc.stderr)
    counts = Counter()
    for line in proc.stdout.splitlines():
        if "::" in line:
            counts[Path(line.split("::", 1)[0]).name] += 1
    return counts


def table(counts: Counter) -> str:
    unknown = sorted(set(counts) - set(META))
    if unknown:
        sys.exit("META 에 없는 테스트 파일: " + ", ".join(unknown))
    empty = [name for name in META if counts.get(name, 0) == 0]
    if empty:
        sys.exit("META 에 있는데 테스트가 하나도 모이지 않은 파일: " + ", ".join(empty))
    rows = ["| 테스트 파일 | 주장 유형 | 개수 | 근거 |", "|---|---|---:|---|"]
    for name, (kind, why) in META.items():
        rows.append(f"| `tests/{name}` | **{kind}** | {counts.get(name, 0)} | {why} |")
    rows.append(f"| | **합계** | **{sum(counts.values())}** | |")
    return "\n".join(rows)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    counts = collect()
    t = table(counts)
    if not args.write:
        print(t)
        return 0
    doc = DOC.read_text(encoding="utf-8")
    if START not in doc or END not in doc or doc.index(START) > doc.index(END):
        sys.exit(f"{DOC.relative_to(ROOT).as_posix()} 에서 표식({START} … {END})을 찾지 못했습니다 — 쓰지 않았습니다")
    head, rest = doc.split(START, 1)
    _, tail = rest.split(END, 1)
    DOC.write_text(head + START + "\n" + t + "\n" + END + tail, encoding="utf-8", newline="\n")
    print(f"{DOC.relative_to(ROOT).as_posix()} 를 고쳤습니다 — 합계 {sum(counts.values())}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
