"""④ 위험 입력 거부 — '거부되어야 한다' 의 정답이 객관적이라 정확도를 주장하는 영역 (ADR-020 · 045).

입력은 전부 코드에서 만든다 (바이너리 픽스처를 저장소에 두지 않는다).
"""
import stat
import zipfile

import pytest

import support
from support import A1, AS_OF
from otai.safeio import (UnsafeInput, bounded_json_loads, check_member_name, inspect_zip,
                         reject_dtd, safe_extract, sanitize_csv_cell)


def make_zip(path, members, compression=zipfile.ZIP_DEFLATED):
    with zipfile.ZipFile(path, "w", compression) as zf:
        for name, data in members:
            zf.writestr(name, data)
    return path


def files_under(d):
    return [p for p in d.rglob("*") if p.is_file()] if d.exists() else []


def test_zip_bomb_rejected_before_extracting(tmp_path):
    z = make_zip(tmp_path / "bomb.zip", [("big.bin", b"\0" * (2 * 1024 * 1024))])
    with pytest.raises(UnsafeInput, match="압축폭탄"):
        inspect_zip(z)
    with pytest.raises(UnsafeInput):
        safe_extract(z, tmp_path / "out")
    assert files_under(tmp_path / "out") == []


@pytest.mark.parametrize("name,reason", [
    ("../evil.txt", "zip slip"),
    ("a/../../evil.txt", "zip slip"),
    ("/abs.txt", "절대 경로"),
    ("C:/x.txt", "드라이브 문자"),
])
def test_member_path_escape_rejected(tmp_path, name, reason):
    z = make_zip(tmp_path / "z.zip", [(name, b"x")])
    with pytest.raises(UnsafeInput, match=reason):
        safe_extract(z, tmp_path / "out")
    assert files_under(tmp_path / "out") == []
    assert not (tmp_path / "evil.txt").exists()


def test_backslash_member_name_rejected():
    # zipfile 은 Windows 에서 '..\\' 를 '../' 로 바꿔 쓰므로 이름 검사 함수를 직접 부른다
    with pytest.raises(UnsafeInput, match="역슬래시"):
        check_member_name("..\\evil.txt")


def test_symlink_member_rejected(tmp_path):
    zi = zipfile.ZipInfo("link")
    zi.external_attr = (stat.S_IFLNK | 0o777) << 16
    with zipfile.ZipFile(tmp_path / "s.zip", "w") as zf:
        zf.writestr(zi, "/etc/passwd")
    with pytest.raises(UnsafeInput, match="심볼릭 링크"):
        safe_extract(tmp_path / "s.zip", tmp_path / "out")
    assert files_under(tmp_path / "out") == []


def test_member_count_and_total_size_limits(tmp_path):
    many = make_zip(tmp_path / "m.zip", [(f"f{i}.txt", b"x") for i in range(11)], zipfile.ZIP_STORED)
    with pytest.raises(UnsafeInput, match="멤버 수 11 > 상한 10"):
        inspect_zip(many, max_members=10)
    big = make_zip(tmp_path / "t.zip", [("a.bin", b"a" * 3000), ("b.bin", b"b" * 3000)], zipfile.ZIP_STORED)
    with pytest.raises(UnsafeInput, match="압축 해제 총량 6000 > 상한 5000"):
        inspect_zip(big, max_total=5000)


def test_json_size_and_depth_limits():
    with pytest.raises(UnsafeInput, match="JSON 크기"):
        bounded_json_loads(b'{"a": "' + b"x" * 50 + b'"}', max_bytes=10, name="big.json")
    bounded_json_loads("[" * 64 + "]" * 64)                       # 64 단계는 통과
    for depth in (65, 100_000):                                   # RecursionError 가 아니라 거부
        with pytest.raises(UnsafeInput, match="JSON 중첩 깊이"):
            bounded_json_loads("[" * depth + "]" * depth)


def test_xml_dtd_rejected():
    with pytest.raises(UnsafeInput, match="DTD"):
        reject_dtd(b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "b">]><x>&a;</x>')


@pytest.mark.parametrize("value", ["=1+1", "+1", "-1", "@SUM(1)", "\t=1", "\r=1"])
def test_csv_formula_cells_prefixed(value):
    assert sanitize_csv_cell(value).startswith("'")


# ------------------------------------------------------------------ 서명 번들
def signed_bundle(root):
    from otai.bundle import export_bundle
    key, pub = support.fixed_keys(root)
    z = root / "b.zip"
    export_bundle([("csaf/adv.json", support.REPO / A1)], z, as_of=AS_OF, key_path=key)
    return z, pub


def rewrite_zip(src, dst, *, drop=(), replace=None, add=()):
    with zipfile.ZipFile(src) as zin, zipfile.ZipFile(dst, "w", zipfile.ZIP_DEFLATED) as zout:
        for info in zin.infolist():
            if info.filename in drop:
                continue
            if replace and info.filename in replace:
                data = replace[info.filename]
            else:
                data = zin.read(info.filename)
            zout.writestr(info.filename, data)
        for name, data in add:
            zout.writestr(name, data)
    return dst


def test_valid_bundle_applies(tmp_path):
    from otai.bundle import apply_bundle, read_current, verify_bundle
    z, pub = signed_bundle(tmp_path)
    assert verify_bundle(z, pub).ok is True
    assert apply_bundle(z, pub, tmp_path / "data").ok is True
    assert read_current(tmp_path / "data") is not None


@pytest.mark.parametrize("case,reason", [
    ("tampered", "해시 불일치: csaf/adv.json"),
    ("unlisted", "매니페스트에 없는 멤버: extra/evil.json"),
    ("no-signature", "매니페스트 또는 서명이 없습니다"),
    ("bomb", "압축폭탄"),
])
def test_bad_bundle_changes_nothing(tmp_path, case, reason):
    from otai.bundle import apply_bundle, read_current, verify_bundle
    z, pub = signed_bundle(tmp_path)
    bad = tmp_path / f"{case}.zip"
    if case == "tampered":
        rewrite_zip(z, bad, replace={"csaf/adv.json": b'{"tampered": true}'})
    elif case == "unlisted":
        rewrite_zip(z, bad, add=[("extra/evil.json", b"{}")])
    elif case == "no-signature":
        rewrite_zip(z, bad, drop=("manifest.sig",))
    else:
        rewrite_zip(z, bad, add=[("bomb.bin", b"\0" * (2 * 1024 * 1024))])
    v = verify_bundle(bad, pub)
    assert v.ok is False and reason in v.reason, v.reason
    assert apply_bundle(bad, pub, tmp_path / "data").ok is False
    assert read_current(tmp_path / "data") is None
    assert files_under(tmp_path / "data") == []        # 스테이징에 풀린 파일도 남지 않는다


def test_wrong_key_rejected(tmp_path):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519
    from otai.bundle import apply_bundle, read_current, verify_bundle
    z, _ = signed_bundle(tmp_path)
    other = tmp_path / "other.pub"
    other.write_bytes(ed25519.Ed25519PrivateKey.from_private_bytes(bytes(range(1, 33))).public_key()
                      .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))
    v = verify_bundle(z, other)
    assert v.ok is False and "서명 검증 실패" in v.reason
    assert apply_bundle(z, other, tmp_path / "data").ok is False
    assert read_current(tmp_path / "data") is None
    assert files_under(tmp_path / "data") == []
