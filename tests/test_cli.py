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
    # bare URL, no "scan" subcommand: that is the default now
    assert main(["https://evil.example/", "-s", str(scope), "--no-color"]) == 0
    out = capsys.readouterr().out
    assert "[SKIP] https://evil.example/" in out and "out of scope" in out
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


def _scope(tmp_path, text="*.target.example\n"):
    f = tmp_path / "scope.txt"
    f.write_text(text)
    return str(f)


def test_targets_from_list_file_and_stdin(tmp_path, capsys, monkeypatch):
    import io

    import downsync.engine as eng

    monkeypatch.setattr(eng.Scanner, "send", lambda *a, **k: None)
    urls = tmp_path / "urls.txt"
    urls.write_text("https://a.evil.example/\n# comment\nhttps://b.evil.example/\n")
    assert main(["-l", str(urls), "-s", _scope(tmp_path), "--silent"]) == 0
    out = capsys.readouterr().out
    assert out.count("[SKIP]") == 2 and "comment" not in out

    class FakeStdin(io.StringIO):
        def isatty(self):
            return False

    monkeypatch.setattr("sys.stdin", FakeStdin("https://c.evil.example/\n"))
    assert main(["-s", _scope(tmp_path), "--silent"]) == 0
    assert "[SKIP] https://c.evil.example/" in capsys.readouterr().out


def test_no_target_is_a_clear_error(tmp_path, capsys, monkeypatch):
    import io

    class FakeStdin(io.StringIO):
        def isatty(self):
            return False

    monkeypatch.setattr("sys.stdin", FakeStdin(""))
    assert main(["-s", _scope(tmp_path)]) == 2
    assert "no target" in capsys.readouterr().err


def test_help_lists_examples(capsys):
    import pytest

    with pytest.raises(SystemExit):
        main(["-h"])
    out = capsys.readouterr().out
    assert "cat urls.txt | downsync" in out and "downsync demo" in out


def test_verdict_lines_and_colour_switch():
    from downsync.engine import Attempt, Report, Result, differentials
    from downsync.ui import Painter, verdict_line

    rep = Report("https://x.example/", "s", protocols={"h2": "ok", "h3": "ok"})
    rep.results = [
        Result("te-header", "h2", "rejected"),
        Result("te-header", "h3", "desync", attempts=[Attempt("200 in 0.01s", "504 in 4.0s")]),
    ]
    rep.differentials = differentials(rep.results)
    plain = verdict_line(Painter(False), rep)
    assert plain == "[VULN] https://x.example/  h3: te-header  (h2 blocks them)"
    assert "\033[" in verdict_line(Painter(True), rep)

    safe = Report("https://y.example/", "s", protocols={"h1": "ok", "h2": "ok", "h3": "unavailable (timeout)"})
    safe.results = [Result("te-header", "h2", "rejected")]
    assert verdict_line(Painter(False), safe).startswith("[SAFE] https://y.example/  h1/h2 checked")

    unsure = Report("https://z.example/", "s", protocols={"h2": "ok"})
    unsure.results = [Result("te-header", "h2", "inconclusive")]
    assert verdict_line(Painter(False), unsure).startswith("[CHECK]")


def test_demo_command_end_to_end(capsys):
    from conftest import free_port

    rc = main(
        [
            "demo",
            "--port",
            str(free_port()),
            "--backend-port",
            str(free_port()),
            "-p",
            "h2,h3",
            "--probes",
            "te-header",
            "--no-color",
            "-t",
            "6",
        ]
    )
    out = capsys.readouterr().out
    assert rc == 3
    assert "[VULN] https://127.0.0.1:" in out and "h3: te-header" in out and "(h2 blocks them)" in out
