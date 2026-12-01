"""① CLI 골든 — 커밋된 입력으로 명령을 돌려 출력 전체를 tests/golden 과 바이트 비교한다.

골든은 **지금 동작을 굳힐 뿐 맞다는 증거가 아니다.** 정확성은 test_goldset.py 가 맡는다.
출력을 일부러 바꿨다면 `python -m pytest --update-golden` 후 diff 와 이유를 커밋에 남긴다.
"""
import json
import zipfile

import pytest

from support import (A1, A2, AS_OF, ASSET_IDS, CSV_SAMPLE, KEV, SITE, TOPOLOGY, asset_path,
                     fixed_keys, mask_sizes, norm_paths, norm_text, run_cli)

ASSET_FILES = [asset_path(a) for a in ASSET_IDS]
ADV = {"036-02": A1, "071-04": A2}
STEM = {A1: "icsa-26-036-02", A2: "icsa-26-071-04"}


@pytest.mark.parametrize("fmt", ["txt", "json"])
@pytest.mark.parametrize("adv", ["036-02", "071-04"])
@pytest.mark.parametrize("asset_id", ASSET_IDS)
def test_decide(sandbox, golden, asset_id, adv, fmt):
    args = ["decide", "--asset", asset_path(asset_id), "--advisory", ADV[adv], "--as-of", AS_OF]
    if fmt == "json":
        args.append("--json")
    r = run_cli(*args)
    assert r.rc == 0, r.err
    golden(f"cli/decide/{STEM[ADV[adv]]}--{asset_id}.{fmt}", norm_text(r.out))


QUEUE = ["queue", "--assets", *ASSET_FILES, "--advisory", A1, A2, "--kev", KEV,
         "--data", "empty", "--as-of", AS_OF]


@pytest.mark.parametrize("topo", ["notopo", "topo"])
@pytest.mark.parametrize("lens", ["default", "ops", "security"])
def test_queue(sandbox, golden, lens, topo):
    args = [*QUEUE, "--lens", lens] + (["--topology", TOPOLOGY] if topo == "topo" else [])
    r = run_cli(*args)
    assert r.rc == 0, r.err
    golden(f"cli/queue/{lens}-{topo}.txt", norm_text(r.out))


def test_queue_json(sandbox, golden):
    r = run_cli(*QUEUE, "--lens", "default", "--topology", TOPOLOGY, "--json")
    assert r.rc == 0, r.err
    golden("cli/queue/default-topo.json", norm_text(r.out))


@pytest.mark.parametrize("target", ["plc-fw48", "plc-r08pcpu", "plc-eol", "plc-lowrisk", "hmi-l2-003"])
def test_paths(sandbox, golden, target):
    r = run_cli("paths", "--topology", TOPOLOGY, "--target", target, "--as-of", AS_OF)
    assert r.rc == 0, r.err
    golden(f"cli/paths/{target}.txt", norm_text(r.out))


def test_sources(sandbox, golden):
    r = run_cli("sources", "--advisory", A1, A2)
    assert r.rc == 0, r.err
    golden("cli/sources.txt", norm_text(r.out))


@pytest.mark.parametrize("fmt", ["txt", "json"])
def test_controls(sandbox, golden, fmt):
    args = ["controls", "--asset", asset_path("melsec-iqr-fw48"), "--advisory", A1, A2,
            "--topology", TOPOLOGY, "--kev", KEV, "--standards", "data/controls", "--as-of", AS_OF]
    if fmt == "json":
        args.append("--json")
    r = run_cli(*args)
    assert r.rc == 0, r.err
    golden(f"cli/controls/melsec-iqr-fw48.{fmt}", norm_text(r.out))


REPORT = ["report", "--assets", *ASSET_FILES, "--advisory", A1, A2, "--topology", TOPOLOGY,
          "--kev", KEV, "--data", "empty", "--as-of", AS_OF]


@pytest.mark.parametrize("ext", ["csv", "html"])
def test_report_text_formats(sandbox, golden, ext):
    r = run_cli(*REPORT, "--out", f"out/report.{ext}")
    assert r.rc == 0, r.err
    # CSV 는 BOM·CRLF 그대로 (한국 Excel 용) — 골든도 바이트 그대로 둔다
    golden(f"cli/report/report.{ext}", (sandbox / f"out/report.{ext}").read_bytes())
    golden(f"cli/report/report.{ext}.stdout.txt", norm_paths(mask_sizes(r.out)))


def test_report_xlsx_cells(sandbox, golden):
    openpyxl = pytest.importorskip("openpyxl")
    r = run_cli(*REPORT, "--out", "out/report.xlsx")
    assert r.rc == 0, r.err
    wb = openpyxl.load_workbook(sandbox / "out/report.xlsx")
    cells = {ws.title: [list(row) for row in ws.iter_rows(values_only=True)] for ws in wb.worksheets}
    golden("cli/report/report.xlsx.cells.json",
           json.dumps(cells, ensure_ascii=False, indent=1).encode("utf-8"))
    golden("cli/report/report.xlsx.stdout.txt", norm_paths(mask_sizes(r.out)))


def test_render(sandbox, golden):
    (sandbox / "out").mkdir(exist_ok=True)   # render 는 --out 의 부모 폴더를 만들지 않는다 (알려진 결함 F9 — 0.5단계에서 고친다)
    r = run_cli("render", "--topology", TOPOLOGY, "--target", "plc-fw48",
                "--out", "out/render.html", "--no-attack", "--as-of", AS_OF)
    assert r.rc == 0, r.err
    # F8: Windows 에서 CRLF 로 쓰인다 — 고칠 때까지 LF 로 맞춰 비교한다
    golden("cli/render/plc-fw48.html", (sandbox / "out/render.html").read_bytes().replace(b"\r\n", b"\n"))
    golden("cli/render/plc-fw48.stdout.txt", norm_paths(r.out))


def test_topology_from_site(sandbox, golden):
    r = run_cli("topology", "--assets", *ASSET_FILES, "--site", SITE,
                "--out", "out/topology.json", "--as-of", AS_OF)
    assert r.rc == 0, r.err
    golden("cli/topology/site-fixtures.json",                       # F8: 위와 같은 이유로 LF 로
           (sandbox / "out/topology.json").read_bytes().replace(b"\r\n", b"\n"))
    golden("cli/topology/site-fixtures.stdout.txt", norm_paths(r.out))


def test_import_csv_dry_run(sandbox, golden):
    r = run_cli("import", "--csv", CSV_SAMPLE, "--out", "out/assets", "--as-of", AS_OF)
    assert r.rc == 0, r.err
    assert not (sandbox / "out/assets").exists(), "dry-run 인데 파일을 썼습니다"
    golden("cli/import/assets-sample.stdout.txt", norm_paths(r.out))


def test_bundle_export_and_verify(sandbox, golden):
    fixed_keys(sandbox)
    r = run_cli("bundle-export", "--include", f"csaf/icsa-26-036-02.json={A1}", f"kev/kev.json={KEV}",
                "--out", "out/b.zip", "--key", "keys/signing.key", "--as-of", AS_OF)
    assert r.rc == 0, r.err
    golden("cli/bundle/export.stdout.txt", norm_paths(mask_sizes(r.out)))
    with zipfile.ZipFile(sandbox / "out/b.zip") as zf:
        golden("cli/bundle/manifest.json", zf.read("manifest.json"))
    v = run_cli("bundle-verify", "--bundle", "out/b.zip", "--pub", "keys/signing.pub", "--as-of", AS_OF)
    assert v.rc == 0, v.err
    golden("cli/bundle/verify.stdout.txt", norm_paths(v.out))
