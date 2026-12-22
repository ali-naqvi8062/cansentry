"""Load captures from the ROAD dataset (https://doi.org/10.5281/zenodo.10462796)."""

import json
from dataclasses import dataclass
from pathlib import Path

import numpy as np

# Rare and constant IDs were replaced with this one to hide the car's model.
FILLER_ID = 0xFFF

# Every line has the same layout, so whole blocks can be decoded at once:
# (1080000000.001017) can0 0D7#0000020080000000
_TEMPLATE = np.frombuffer(b"(0000000000.000000) can0 000#0000000000000000\n", np.uint8)
_IS_DIGIT = np.zeros(len(_TEMPLATE), bool)
_IS_DIGIT[1:11] = _IS_DIGIT[12:18] = True
_IS_HEX = np.zeros(len(_TEMPLATE), bool)
_IS_HEX[25:28] = _IS_HEX[29:45] = True
_BLOCK_LINES = 1 << 20

_NIBBLE = np.full(256, 255, np.uint8)
_NIBBLE[np.frombuffer(b"0123456789ABCDEF", np.uint8)] = np.arange(16)


@dataclass(frozen=True)
class Capture:
    name: str
    time_us: np.ndarray  # int64, microseconds since the first frame
    can_id: np.ndarray  # uint16
    data: np.ndarray  # uint8, shape (frames, 8)
    injected: np.ndarray | None  # bool, None if the frames can't be labelled


def load_capture(path: str | Path) -> Capture:
    path = Path(path)
    time_us, can_id, data = read_frames(path)
    with open(path.parent / "capture_metadata.json", encoding="utf-8") as f:
        metadata = json.load(f).get(path.stem)
    if metadata is None:
        raise ValueError(f"{path}: not listed in capture_metadata.json")
    return Capture(path.stem, time_us, can_id, data, _label(metadata, time_us, can_id, data))


def read_frames(path: str | Path) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Return time_us, can_id and data for every frame in a ROAD log."""
    width = len(_TEMPLATE)
    count, extra = divmod(Path(path).stat().st_size, width)
    if count == 0 or extra:
        raise ValueError(f"{path}: expected {width}-byte lines")

    time_us = np.empty(count, np.int64)
    can_id = np.empty(count, np.uint16)
    data = np.empty((count, 8), np.uint8)
    with open(path, "rb") as f:
        for start in range(0, count, _BLOCK_LINES):
            stop = min(start + _BLOCK_LINES, count)
            lines = np.fromfile(f, np.uint8, (stop - start) * width).reshape(-1, width)
            nibbles = _NIBBLE[lines]
            ok = np.where(_IS_DIGIT, nibbles < 10, np.where(_IS_HEX, nibbles < 16, True))
            ok &= _IS_DIGIT | _IS_HEX | (lines == _TEMPLATE)
            bad = np.flatnonzero(~ok.all(axis=1))
            if bad.size:
                raise ValueError(f"{path}:{start + bad[0] + 1}: unexpected line format")

            time_us[start:stop] = _to_int(nibbles[:, _IS_DIGIT], 10)
            can_id[start:stop] = _to_int(nibbles[:, 25:28], 16)
            payload = nibbles[:, 29:45]
            data[start:stop] = payload[:, ::2] << 4 | payload[:, 1::2]
    return time_us - time_us[0], can_id, data


def _to_int(digits: np.ndarray, base: int) -> np.ndarray:
    value = np.zeros(len(digits), np.int64)
    for column in digits.T:
        value = value * base + column
    return value


def _label(
    metadata: dict, time_us: np.ndarray, can_id: np.ndarray, data: np.ndarray
) -> np.ndarray | None:
    if "injection_interval" not in metadata:
        return np.zeros(len(time_us), bool)
    # The accelerator attacks happened before recording started, so there is
    # nothing to point at in the log.
    if metadata["injection_interval"] is None:
        return None

    start, end = (round(seconds * 1e6) for seconds in metadata["injection_interval"])
    injected = (time_us >= start) & (time_us <= end)
    if metadata["injection_id"] != "XXX":
        injected &= can_id == int(metadata["injection_id"], 16)

    # The real ECU keeps sending on the target ID during an attack, so the
    # payload has to match too. X means the attacker left that digit alone.
    pattern = metadata["injection_data_str"]
    mask = bytes.fromhex("".join("0" if c == "X" else "F" for c in pattern))
    value = bytes.fromhex(pattern.replace("X", "0"))
    masked = data & np.frombuffer(mask, np.uint8)
    return injected & (masked == np.frombuffer(value, np.uint8)).all(axis=1)
