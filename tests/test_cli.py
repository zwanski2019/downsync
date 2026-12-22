import json

from downsync.cli import main


def test_probes_lists_everything(capsys):
    assert main(["probes"]) == 0
    out = capsys.readouterr().out
    assert "te-trailer" in out and "h1-te-cl" in out and "[gated]" in out


def test_scan_refuses_without_scope(monkeypatch, tmp_path, capsys):
    monkeypatch.delenv("DOWNSYNC_SCOPE", raising=False)
    monkeypatch.setenv("HUNTLEASH_CWD", str(tmp_path))
    monkeypatch.chdir(tmp_path)
    assert main(["scan", "https://example.com/"]) == 2
    assert "never scans without" in capsys.readouterr().err


def test_scan_refuses_out_of_scope_before_any_packet(tmp_path, capsys, monkeypatch):
    sent = []
    import downsync.engine as eng

    monkeypatch.setattr(eng.Scanner, "send", lambda *a, **k: sent.append(a))
    scope = tmp_path / "scope.txt"
    scope.write_text("*.target.example\n")
    assert main(["scan", "https://evil.example/", "--scope", str(scope)]) == 2
    assert "out of scope" in capsys.readouterr().err
    assert sent == []


def test_check_command(tmp_path, capsys):
    scope = tmp_path / "scope.txt"
    scope.write_text("198.51.100.0/24\n")
    assert main(["check", "https://198.51.100.9/", "--scope", str(scope)]) == 0
    assert main(["check", "https://203.0.113.9/", "--scope", str(scope)]) == 1


def test_unknown_probe_is_an_error(tmp_path):
    import pytest

    with pytest.raises(SystemExit):
        main(["scan", "https://198.51.100.9/", "--scope", str(tmp_path / "x"), "--probes", "nope"])


def test_mcp_tools_registered_and_scope_checked(monkeypatch, tmp_path):
    from downsync import mcp_server

    scope = tmp_path / "scope.txt"
    scope.write_text("127.0.0.1\n")
    monkeypatch.setenv("DOWNSYNC_SCOPE", str(scope))
    assert json.loads(mcp_server.check_scope("https://127.0.0.1:8443/"))["allowed"] is True
    assert json.loads(mcp_server.check_scope("https://example.com/"))["allowed"] is False
    assert len(json.loads(mcp_server.list_probes())) >= 12


def test_stall_classification():
    from downsync.engine import Config, Scanner, Target
    from downsync.transport.common import Outcome

    s = Scanner(Target.parse("https://198.51.100.9/"), Config(slow_margin=3.0))
    ok = Outcome("response", 0.05, 200)
    assert s._slow(ok, Outcome("timeout", 8.0))
    assert s._slow(ok, Outcome("response", 1.0, 504))  # gateway gave up on the back-end
    assert not s._slow(ok, Outcome("response", 1.0, 502))  # fast 502: not a stall
    assert s._slow(ok, Outcome("response", 5.0, 502))
    assert not s._slow(ok, Outcome("response", 0.05, 200))
    assert not s._slow(Outcome("response", 1.0, 504), Outcome("response", 1.0, 504))
