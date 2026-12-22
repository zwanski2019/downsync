from downsync.probes import BY_ID, PROBES, TE_STALL, TE_VALID, select
from downsync.transport.common import Request


def test_ids_unique_and_documented():
    assert len(BY_ID) == len(PROBES)
    for p in PROBES:
        assert p.title and p.why and p.protocols


def test_pairs_differ_in_one_place_only():
    for p in PROBES:
        v, i = p.build(b"t.example", False), p.build(b"t.example", True)
        assert v != i
        if isinstance(v, Request):
            same_headers = v.headers == i.headers
            same_body = v.data == i.data
            assert same_headers or same_body, p.id  # one of the two is untouched


def test_invalid_twins_never_leave_spare_bytes():
    """Hang-only design: an invalid twin is either a chunked body with no last-chunk or a body shorter
    than its declared length, so a vulnerable back-end waits instead of reading a second request."""
    for p in PROBES:
        if p.protocols == ("h1",):
            continue
        i = p.build(b"t.example", True)
        body = b"".join(i.data)
        declared = [int(v) for n, v in i.headers + (i.trailers or []) if n == b"content-length"]
        if declared:
            assert declared[0] > len(body), p.id
        else:
            assert i.data == TE_STALL and b"0\r\n\r\n" not in body, p.id
    assert TE_VALID == [b"0\r\n\r\n"]


def test_select_filters_by_protocol():
    assert {p.id for p in select(None, ["h1"])} == {"h1-cl-te", "h1-te-cl"}
    assert all("h3" in p.protocols for p in select(None, ["h3"]))
    assert [p.id for p in select(["te-header"], ["h2"])] == ["te-header"]
