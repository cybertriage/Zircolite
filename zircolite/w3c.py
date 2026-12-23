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

The decoded fields (``IIS...``) carry the names used by the rules of
https://github.com/Yamato-Security/iis-sigma-rules, whose README defines them.
"""

import re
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
_TO_BYTES = {ord(character): surrogate for surrogate, character in _FROM_BYTES.items()}


def readable(text: str) -> str:
    """*text* with the bytes that are not UTF-8 read as Windows-1252."""
    return text if text.isascii() else text.translate(_FROM_BYTES)


class Columns:
    """The columns that one ``#Fields:`` line names."""

    __slots__ = ("log_type", "names", "numbers")

    def __init__(self, line: str):
        # Sigma writes cs(User-Agent) as cs-user-agent
        names = line.partition(":")[2].lower().replace("(", "-").replace(")", "").split()
        self.names = tuple(names)
        self.numbers = tuple(name for name in names if name in NUMBERS)
        # Other programs log this way too, the Windows firewall for one. Only
        # a server of web requests has cs- columns.
        self.log_type = (
            "HTTPERR" if "s-reason" in names
            else "IIS" if any(name.startswith("cs-") for name in names)
            else None
        )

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
        if self.log_type is not None:
            event["IISLogType"] = self.log_type
        if uri is not None and path is not None:
            event["c-uri"] = readable(uri)
            event.update(decoded_fields(uri, path))
        return event


def decoded_fields(uri: str, path: str) -> dict[str, str]:
    """The readings of a request's URI and path that rules test."""
    decoded = decode_url(path)
    fields = {
        "IISDecodedURI": decoded if uri == path else decode_url(uri),
        "IISDecodedPath": decoded,
        "IISCanonicalPath": canonical_path(decoded),
    }
    if not path.isascii():
        repaired = _repair(path)
        if repaired != readable(path):
            fields["IISRecoveredPath"] = decode_url(repaired)
        # Byte 0x85 is an ellipsis in Windows-1252, but U+0085 in ISO 8859-1,
        # which ends a line of C#
        if "\udc85" in path:
            fields["IISAnsiControlPath"] = decode_url(path.replace("\udc85", "\x85"))
    return fields


def _repair(text: str) -> str:
    """*text* with the UTF-8 that was taken for Windows-1252 read as UTF-8."""
    raw = text.translate(_TO_BYTES).encode("utf-8", "surrogateescape")
    return readable(raw.decode("utf-8", "surrogateescape"))


_ESCAPES = re.compile(r"(?:%u[0-9a-f]{4})+|(?:%[0-9a-f]{2})+", re.IGNORECASE)


def _unescape(match: re.Match[str]) -> str:
    escapes = match[0].lower()
    if escapes.startswith("%u"):
        # UTF-16 units. A surrogate without its pair could not be stored.
        return bytes.fromhex(escapes.replace("%u", "")).decode("utf-16-be", "replace")
    return readable(bytes.fromhex(escapes.replace("%", "")).decode("utf-8", "surrogateescape"))


def decode_url(text: str) -> str:
    """*text* with its escapes undone, and those they hid (``%2527``)."""
    text = readable(text).replace("+", " ")
    # More than the server, ASP.NET and an application would undo together
    for _ in range(4):
        if "%" not in text:
            break
        text = _ESCAPES.sub(_unescape, text)
    return text


# ASP.NET takes the session ID it keeps in the path out of it, along with the
# slash before: /a/(S(...))/page.aspx, and /b/(S(...))in/ is /bin/
_COOKIELESS = re.compile(r"/\((?:[a-z]\([^)/]*\))+\)")
_PARAMETERS = re.compile(r"/?;[^/]*")
# Windows ignores them at the end of a name. "..." is no such name.
_TRAILING_DOTS = re.compile(r"(?<=[^/. ])[. ]+(?=/|$)")
_SLASHES = re.compile(r"/{2,}")


def canonical_path(path: str) -> str:
    """One spelling for the paths under which Windows and ASP.NET find the same file."""
    path = path.replace("\\", "/").lower()
    path = _COOKIELESS.sub("", path)
    path = _PARAMETERS.sub("", path)
    path = path.replace("::$data", "")
    path = _TRAILING_DOTS.sub("", path)
    return _SLASHES.sub("/", f"/{path}")
