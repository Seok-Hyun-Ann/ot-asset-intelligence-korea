import support


def test_sandbox_holds_only_committed_inputs(sandbox):
    files = sorted(p.relative_to(sandbox).as_posix() for p in sandbox.rglob("*") if p.is_file())
    assert files == sorted(support.TRACKED)


def test_run_cli_captures_stdout(sandbox):
    r = support.run_cli("decide", "--asset", support.asset_path("melsec-iqr-fw48"),
                        "--advisory", support.A1, "--as-of", support.AS_OF)
    assert r.rc == 0, r.err
    assert "affected_confirmed" in r.out


def test_run_cli_twice_in_one_test(sandbox):
    """main() 이 sys.stdout 을 다시 감싸도 두 번째 호출이 깨지지 않는다."""
    for _ in range(2):
        r = support.run_cli("sources", "--advisory", support.A1, support.A2)
        assert r.rc == 0 and r.out
