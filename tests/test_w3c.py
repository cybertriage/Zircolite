"""Tests for the rows of W3C extended logs, as IIS and HTTP.sys write them."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))

from zircolite.w3c import Columns, canonical_path, decode_url

IIS = (
    "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip "
    "cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken"
)
HTTPERR = (
    "#Fields: date time c-ip c-port s-ip s-port cs-version cs-method cs-uri streamid "
    "sc-status s-siteid s-reason s-queuename"
)


class TestColumns:
    """A row becomes one event, under the names that Sigma rules use."""

    def test_iis_row(self):
        row = (
            "2024-01-15 10:00:05 192.0.2.10 GET /My+Shop.aspx id=%2527x 443 - 203.0.113.5 "
            "Mozilla/5.0+(x64) - 404 0 2 31"
        )
        assert Columns(IIS).event(row, 5) == {
            "date": "2024-01-15",
            "time": "10:00:05",
            "timestamp": "2024-01-15 10:00:05",
            "s-ip": "192.0.2.10",
            "s-port": 443,
            "c-ip": "203.0.113.5",
            "cs-method": "GET",
            "cs-uri-stem": "/My+Shop.aspx",
            "cs-uri-query": "id=%2527x",
            "cs-user-agent": "Mozilla/5.0+(x64)",
            "sc-status": 404,
            "sc-substatus": 0,
            "sc-win32-status": 2,
            "time-taken": 31,
            "c-uri": "/My+Shop.aspx?id=%2527x",
            "IISDecodedURI": "/My Shop.aspx?id='x",
            "IISDecodedPath": "/My Shop.aspx",
            "IISCanonicalPath": "/my shop.aspx",
            "IISLogType": "IIS",
            "LineNumber": 5,
        }

    def test_httperr_row(self):
        """HTTP.sys logs the path and the query in one column; rules read them apart."""
        row = (
            "2024-01-15 10:02:11 203.0.113.5 51514 192.0.2.10 443 HTTP/1.1 GET "
            "/..%255cWin.ini?x=1?y - 400 - URL -"
        )
        event = Columns(HTTPERR).event(row, 5)
        assert event["IISLogType"] == "HTTPERR"
        assert event["c-uri"] == event["cs-uri"] == "/..%255cWin.ini?x=1?y"
        assert event["cs-uri-stem"] == "/..%255cWin.ini"
        assert event["cs-uri-query"] == "x=1?y"
        assert event["IISDecodedURI"] == "/..\\Win.ini?x=1?y"
        assert event["IISCanonicalPath"] == "/../win.ini"
        assert (event["c-port"], event["sc-status"], event["s-reason"]) == (51514, 400, "URL")

    def test_httperr_row_without_a_request(self):
        row = (
            "2024-01-15 10:04:40 198.51.100.7 50122 192.0.2.10 443 - - - - - - "
            "Timer_ConnectionIdle -"
        )
        event = Columns(HTTPERR).event(row, 6)
        assert event["s-reason"] == "Timer_ConnectionIdle"
        assert not {"cs-uri-stem", "c-uri", "IISDecodedPath", "sc-status"} & event.keys()

    def test_log_of_another_program_has_no_iis_log_type(self):
        columns = Columns("#Fields: date time action protocol src-ip dst-ip src-port dst-port")
        event = columns.event("2024-01-15 10:00:00 ALLOW TCP 192.0.2.1 192.0.2.2 50000 443", 5)
        assert event["src-ip"] == "192.0.2.1"
        assert "IISLogType" not in event

    @pytest.mark.parametrize("row", ["/a", "/a x=1 200", "/a  x=1"])
    def test_row_with_another_number_of_values(self, row):
        with pytest.raises(ValueError, match=r"^line 9 has \d value\(s\) for 2 column\(s\)$"):
            Columns("#Fields: cs-uri-stem cs-uri-query").event(row, 9)

    def test_space_at_the_end_is_not_a_value(self):
        columns = Columns("#Fields: cs-uri-stem sc-status ")
        assert columns.event("/a 200 ", 1)["sc-status"] == 200

    def test_text_in_a_number_column_stays_text(self):
        event = Columns("#Fields: sc-status time-taken sc-bytes").event("OK 0.5 ²", 1)
        assert (event["sc-status"], event["time-taken"], event["sc-bytes"]) == ("OK", "0.5", "²")

    def test_no_timestamp_without_a_date(self):
        assert "timestamp" not in Columns("#Fields: time cs-uri-stem").event("10:00:00 /a", 1)


def event_of(row: bytes, columns="cs-uri-stem"):
    """The event of a row as the reader hands it over, whatever its encoding."""
    return Columns(f"#Fields: {columns}").event(row.decode("utf-8", "surrogateescape"), 1)


class TestReadings:
    """Which characters the bytes of a row stand for."""

    def test_utf8(self):
        event = event_of("/é“日本”".encode())
        assert event["cs-uri-stem"] == event["IISDecodedPath"] == "/é“日本”"
        assert "IISRecoveredPath" not in event

    def test_bytes_that_are_not_utf8_are_windows_1252(self):
        event = event_of(b"/\xe9-\x93x\x94")
        assert event["cs-uri-stem"] == event["c-uri"] == event["IISDecodedPath"] == "/é-“x”"
        assert "IISRecoveredPath" not in event

    def test_both_in_one_row(self):
        """A client sends the path and the query in the encodings it likes."""
        event = event_of(b"/\xc3\xa9 x=\xe9", "cs-uri-stem cs-uri-query")
        assert (event["cs-uri-stem"], event["cs-uri-query"]) == ("/é", "x=é")
        assert event["IISDecodedURI"] == "/é?x=é"

    def test_utf8_taken_for_windows_1252(self):
        event = event_of("/â€œx.aspxâ€\x9d".encode())
        assert event["IISDecodedPath"] == "/â€œx.aspxâ€\x9d"
        assert event["IISRecoveredPath"] == "/“x.aspx”"

    def test_byte_85(self):
        event = event_of(b"/a\x85b%27")
        assert event["cs-uri-stem"] == "/a…b%27"
        assert event["IISAnsiControlPath"] == "/a\x85b'"

    @pytest.mark.parametrize("path", ["/a…b", "/a%85b", "/a\x85b"])
    def test_other_ways_to_that_character(self, path):
        assert "IISAnsiControlPath" not in event_of(path.encode())

    def test_every_byte_can_be_stored(self):
        """SQLite refuses the characters that stand for undecodable bytes."""
        raw = bytes(byte for byte in range(256) if byte != 0x20)
        escaped = "".join(f"%{byte:02x}" for byte in range(256)).encode()
        for row in (raw, raw[::-1], escaped, b"%ud800%udc80x%udfff", b"%ed%a0%80"):
            for value in event_of(row).values():
                str(value).encode("utf-8")


@pytest.mark.parametrize("text,decoded", [
    ("/a+b%20c", "/a b c"),
    ("%2b", "+"),
    ("%27", "'"),
    ("%2527", "'"),
    ("%25252527", "'"),
    ("%c3%A9", "é"),
    ("%e9", "é"),
    ("%93x%94", "“x”"),
    ("%c0%ae", "À®"),
    ("%u0027%U2028", "'\u2028"),
    ("%ud83d%ude00", "😀"),
    ("%ud83d", "\ufffd"),
    ("a.php%00.jpg", "a.php\x00.jpg"),
    ("%25u0027", "'"),
    ("100%", "100%"),
    ("%zz%4", "%zz%4"),
    ("%u12", "%u12"),
])
def test_decode_url(text, decoded):
    assert decode_url(text) == decoded


@pytest.mark.parametrize("path,canonical", [
    ("/Web.Config", "/web.config"),
    ("\\a\\b", "/a/b"),
    ("//a///b/", "/a/b/"),
    ("a/b", "/a/b"),
    ("", "/"),
    # Session IDs, as ASP.NET takes them out
    ("/(S(x1y2))/a.aspx", "/a.aspx"),
    ("/(A(1)S(2(3)F(4))/a.aspx", "/a.aspx"),
    ("/b/(S(x))in/a.dll", "/bin/a.dll"),
    ("/a(S(x))b", "/a(s(x))b"),
    ("/(copy)/a.aspx", "/(copy)/a.aspx"),
    # Parameters
    ("/a.aspx;.jpg", "/a.aspx"),
    ("/a.aspx/;x=1", "/a.aspx"),
    ("/a;x=1/b.aspx", "/a/b.aspx"),
    # Other names that Windows gives the same file
    ("/web.config::$DATA", "/web.config"),
    ("/web.config. .", "/web.config"),
    ("/a. /b./c", "/a/b/c"),
    ("/../.../b", "/../.../b"),
    ("/(S(x))/Bin.//A.Dll::$Data;y", "/bin/a.dll"),
])
def test_canonical_path(path, canonical):
    assert canonical_path(path) == canonical
