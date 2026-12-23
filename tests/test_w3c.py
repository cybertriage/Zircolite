"""Tests for the rows of W3C extended logs, as IIS and HTTP.sys write them."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))

from zircolite.w3c import Columns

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
            "LineNumber": 5,
        }

    def test_httperr_row(self):
        """HTTP.sys logs the path and the query in one column; rules read them apart."""
        row = (
            "2024-01-15 10:02:11 203.0.113.5 51514 192.0.2.10 443 HTTP/1.1 GET "
            "/..%255cWin.ini?x=1?y - 400 - URL -"
        )
        event = Columns(HTTPERR).event(row, 5)
        assert event["c-uri"] == event["cs-uri"] == "/..%255cWin.ini?x=1?y"
        assert event["cs-uri-stem"] == "/..%255cWin.ini"
        assert event["cs-uri-query"] == "x=1?y"
        assert (event["c-port"], event["sc-status"], event["s-reason"]) == (51514, 400, "URL")

    def test_httperr_row_without_a_request(self):
        row = (
            "2024-01-15 10:04:40 198.51.100.7 50122 192.0.2.10 443 - - - - - - "
            "Timer_ConnectionIdle -"
        )
        event = Columns(HTTPERR).event(row, 6)
        assert event["s-reason"] == "Timer_ConnectionIdle"
        assert not {"cs-uri-stem", "c-uri", "sc-status"} & event.keys()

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
        assert event["cs-uri-stem"] == "/é“日本”"

    def test_bytes_that_are_not_utf8_are_windows_1252(self):
        event = event_of(b"/\xe9-\x93x\x94")
        assert event["cs-uri-stem"] == event["c-uri"] == "/é-“x”"

    def test_both_in_one_row(self):
        """A client sends the path and the query in the encodings it likes."""
        event = event_of(b"/\xc3\xa9 x=\xe9", "cs-uri-stem cs-uri-query")
        assert (event["cs-uri-stem"], event["cs-uri-query"]) == ("/é", "x=é")
        assert event["c-uri"] == "/é?x=é"

    def test_every_byte_can_be_stored(self):
        """SQLite refuses the characters that stand for undecodable bytes."""
        raw = bytes(byte for byte in range(256) if byte != 0x20)
        for row in (raw, raw[::-1]):
            for value in event_of(row).values():
                str(value).encode("utf-8")
