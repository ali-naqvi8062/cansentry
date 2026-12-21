"""Read CAN logs written by `candump -L`."""

import re
from collections.abc import Iterator
from pathlib import Path
from typing import NamedTuple

MAX_EXTENDED_ID = 0x1FFFFFFF

# (1436509052.249713) can0 044#2A366C2BBA
# Newer can-utils versions can append the direction, R or T.
_LINE = re.compile(
    r"\((?P<time>\d+\.\d+)\)\s+(?P<channel>\S+)\s+"
    r"(?P<id>[0-9A-Fa-f]{8}|[0-9A-Fa-f]{3})#"
    r"(?:(?P<remote>R)(?P<remote_dlc>[0-8])?|(?P<data>(?:[0-9A-Fa-f]{2}){0,8}))"
    r"(?:\s+[RT])?"
)


class Frame(NamedTuple):
    time: float
    can_id: int
    dlc: int
    data: bytes
    channel: str
    extended: bool = False
    remote: bool = False


def parse_line(line: str) -> Frame:
    match = _LINE.fullmatch(line.strip())
    if match is None:
        raise ValueError(f"not a candump log line: {line.strip()!r}")

    can_id = int(match["id"], 16)
    extended = len(match["id"]) == 8
    # candump writes error frames as 8-digit IDs with a flag above the 29 ID bits.
    # 3-digit IDs over 7FF aren't valid on a bus, but ROAD uses FFF for filler frames.
    if can_id > MAX_EXTENDED_ID:
        raise ValueError(f"CAN ID out of range: {match['id']}")

    remote = match["remote"] is not None
    data = b"" if remote else bytes.fromhex(match["data"])
    return Frame(
        time=float(match["time"]),
        can_id=can_id,
        dlc=int(match["remote_dlc"] or 0) if remote else len(data),
        data=data,
        channel=match["channel"],
        extended=extended,
        remote=remote,
    )


def read_log(path: str | Path) -> Iterator[Frame]:
    with open(path, encoding="ascii") as f:
        for number, line in enumerate(f, start=1):
            if not line.strip():
                continue
            try:
                yield parse_line(line)
            except ValueError as err:
                raise ValueError(f"{path}:{number}: {err}") from err
