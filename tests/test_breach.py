import io

from password_checker.breach import (
    check_offline,
    check_online,
    check_password,
    parse_range_response,
    sha1_hex,
    split_hash,
)


class FakeResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def fake_opener(body: str, seen: list | None = None):
    def _open(request, timeout=None):
        if seen is not None:
            seen.append(request.full_url)
        return FakeResponse(body.encode())
    return _open


def test_sha1_is_uppercase_hex():
    digest = sha1_hex("password")
    assert digest == digest.upper()
    assert len(digest) == 40


def test_split_hash():
    prefix, suffix = split_hash("5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8")
    assert prefix == "5BAA6"
    assert suffix == "1E4C9B93F3F0682250B6CF8331B7EE68FD8"


def test_parse_range_response_finds_count():
    body = "0018A45C4D1DEF81644B54AB7F969B88D65:3\r\n1E4C9B93F3F0682250B6CF8331B7EE68FD8:9659365\r\n"
    assert parse_range_response(body, "1E4C9B93F3F0682250B6CF8331B7EE68FD8") == 9659365
    assert parse_range_response(body, "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF") == 0


def test_online_check_only_sends_prefix():
    seen: list[str] = []
    result = check_online(
        "password",
        opener=fake_opener("1E4C9B93F3F0682250B6CF8331B7EE68FD8:9659365", seen),
    )
    assert result.count == 9659365
    assert result.source == "hibp"
    assert seen and seen[0].endswith("/5BAA6")


def test_network_error_falls_back_to_offline():
    def broken(request, timeout=None):
        raise OSError("no route to host")

    result = check_password("password", opener=broken)
    assert result.checked
    assert result.source == "offline"
    assert result.count == 1
    assert "no route" in result.error


def test_offline_clean_password():
    result = check_offline("correct-horse-battery-staple-42")
    assert result.count == 0
    assert not result.breached


def test_network_disabled_never_calls_out():
    def explode(request, timeout=None):
        raise AssertionError("network should not be used")

    result = check_password("password", allow_network=False, opener=explode)
    assert result.source == "offline"
