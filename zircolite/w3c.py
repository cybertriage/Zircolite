"""
Rows of W3C extended log files, as IIS and HTTP.sys write them.

A ``#Fields:`` line names the columns of the rows after it, and another one can
change them partway through a file. One space separates the values, ``-`` is an
empty one, and a space inside a value is written ``+``. Times are in UTC.
HTTP.sys logs the requests that never reached IIS the same way, with columns of
its own (the HTTPERR files).

IIS writes UTF-8 or the ANSI code page of the server, and nothing in the file
says which. Open a log with ``errors="surrogateescape"``: the bytes that are not
UTF-8 are read here as Windows-1252.
"""

from typing import Any

# Columns that rules compare as numbers, as in `sc-status|gte: 300`
NUMBERS = frozenset({
    "c-port", "cs-bytes", "s-port", "sc-bytes", "sc-status", "sc-substatus",
    "sc-win32-status", "time-taken",
})

# The surrogate that stands for a byte, and its character in Windows-1252. As
# Windows converts it: the five bytes the code page leaves undefined are the
# control characters of the same value.
_FROM_BYTES = {
    0xDC00 + byte: bytes([byte]).decode("cp1252", "ignore") or chr(byte)
    for byte in range(0x80, 0x100)
}


def readable(text: str) -> str:
    """*text* with the bytes that are not UTF-8 read as Windows-1252."""
    return text if text.isascii() else text.translate(_FROM_BYTES)


class Columns:
    """The columns that one ``#Fields:`` line names."""

    __slots__ = ("names", "numbers")

    def __init__(self, line: str):
        # Sigma writes cs(User-Agent) as cs-user-agent
        names = line.partition(":")[2].lower().replace("(", "-").replace(")", "").split()
        self.names = tuple(names)
        self.numbers = tuple(name for name in names if name in NUMBERS)

    def event(self, row: str, line_number: int) -> dict[str, Any]:
        """The fields of one row, without the columns the row leaves empty.

        Raises:
            ValueError: If the row has another number of values than columns.
        """
        values = row.rstrip(" ").split(" ")
        if len(values) != len(self.names):
            raise ValueError(
                f"line {line_number} has {len(values)} value(s) for {len(self.names)} column(s)"
            )
        logged = {
            name: value for name, value in zip(self.names, values, strict=True) if value != "-"
        }
        uri, path, query = (logged.get(name) for name in ("cs-uri", "cs-uri-stem", "cs-uri-query"))
        if path is not None:
            uri = path if query is None else f"{path}?{query}"
        elif uri is not None:
            # HTTP.sys logs both parts in one column
            path, _, query = uri.partition("?")
            logged["cs-uri-stem"] = path
            if query:
                logged["cs-uri-query"] = query

        event: dict[str, Any] = {name: readable(value) for name, value in logged.items()}
        for name in self.numbers:
            value = event.get(name)
            if value is not None and value.isascii() and value.isdigit():
                event[name] = int(value)
        if "date" in event and "time" in event:
            event["timestamp"] = f"{event['date']} {event['time']}"
        event["LineNumber"] = line_number
        if uri is not None:
            event["c-uri"] = readable(uri)
        return event
