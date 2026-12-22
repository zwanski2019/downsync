import pytest

from downsync.scope import Scope, ScopeError

SCOPE = """
# program foo
*.target.example
api.other.example
198.51.100.0/24
!admin.target.example
"""


def test_wildcards_hosts_cidrs_and_excludes():
    s = Scope.from_text(SCOPE)
    assert s.check("https://www.target.example/", resolve=False).allowed
    assert not s.check("https://target.example/", resolve=False).allowed  # wildcard is not the apex
    assert s.check("api.other.example", resolve=False).allowed
    assert not s.check("https://admin.target.example/", resolve=False).allowed
    assert s.check("https://198.51.100.20:8443/", resolve=False).allowed
    assert not s.check("https://198.51.101.1/", resolve=False).allowed
    assert not s.check("https://evil.example/", resolve=False).allowed


def test_internal_addresses_need_explicit_listing():
    assert not Scope.from_text("localhost.target.example").check("https://127.0.0.1/").allowed
    assert Scope.from_text("127.0.0.1").check("https://127.0.0.1:8443/").allowed
    s = Scope.from_text("*.target.example")
    # a listed hostname that resolves into private space is refused unless that space is listed
    import downsync.scope as mod

    orig = mod._resolve
    mod._resolve = lambda h: ["10.1.2.3"]
    try:
        assert not s.check("https://intra.target.example/").allowed
        assert Scope.from_text("*.target.example\n10.0.0.0/8").check("https://intra.target.example/").allowed
    finally:
        mod._resolve = orig


def test_no_scope_means_no_scan(monkeypatch, tmp_path):
    monkeypatch.delenv("DOWNSYNC_SCOPE", raising=False)
    monkeypatch.delenv("HUNTLEASH_POLICY", raising=False)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HUNTLEASH_CWD", str(tmp_path))
    with pytest.raises(ScopeError):
        Scope.discover(None)
    with pytest.raises(ScopeError):
        Scope.load(tmp_path / "missing.txt")
