from pathlib import Path

import numpy as np
import pytest

from cansentry.candump import read_log
from cansentry.road import FILLER_ID, load_capture, read_frames

ROAD = Path(__file__).parent / "fixtures" / "road"
LOGS = sorted(ROAD.glob("*/*.log"))


@pytest.mark.parametrize("path", LOGS, ids=lambda p: p.stem)
def test_matches_line_parser(path):
    time_us, can_id, data = read_frames(path)
    frames = list(read_log(path))
    start = frames[0].time
    assert time_us.tolist() == [round((f.time - start) * 1e6) for f in frames]
    assert can_id.tolist() == [f.can_id for f in frames]
    assert [row.tobytes() for row in data] == [f.data for f in frames]


def test_ambient_has_no_injected_frames():
    capture = load_capture(ROAD / "ambient" / "ambient_dyno_reverse.log")
    assert FILLER_ID in capture.can_id
    assert not capture.injected.any()


def test_real_frames_on_the_target_id_are_not_injected():
    capture = load_capture(ROAD / "attacks" / "correlated_signal_attack_1.log")
    start, end = 9_191_851, 30_050_109
    during = (capture.time_us >= start) & (capture.time_us <= end)
    target = during & (capture.can_id == 0x6E0)
    assert capture.injected.any()
    assert (target & ~capture.injected).any()
    assert not (capture.injected & ~target).any()
    assert set(map(bytes, capture.data[capture.injected])) == {bytes.fromhex("595945450000FFFF")}


def test_interval_includes_both_ends():
    capture = load_capture(ROAD / "attacks" / "correlated_signal_attack_1.log")
    times = capture.time_us[capture.injected]
    assert (times[0], times[-1]) == (9_191_851, 30_050_109)


def test_masquerade_target_frames_are_all_injected():
    capture = load_capture(ROAD / "attacks" / "correlated_signal_attack_1_masquerade.log")
    during = (capture.time_us >= 9_191_851) & (capture.time_us <= 30_050_109)
    target = during & (capture.can_id == 0x6E0)
    np.testing.assert_array_equal(capture.injected, target)


def test_fuzzing_matches_any_id():
    capture = load_capture(ROAD / "attacks" / "fuzzing_attack_1.log")
    assert len(set(capture.can_id[capture.injected])) > 1
    assert (capture.data[capture.injected] == 0xFF).all()


def test_accelerator_attack_has_no_labels():
    assert load_capture(ROAD / "attacks" / "accelerator_attack_drive_1.log").injected is None


GOOD = b"(1000000000.000000) can0 123#0011223344556677\n"


@pytest.mark.parametrize(
    "bad",
    [
        b"(1000000000.000000) can0 12G#0011223344556677\n",
        b"(100000000A.000000) can0 123#0011223344556677\n",
        b"(1000000000.000000) can1 123#0011223344556677\n",
    ],
)
def test_reports_bad_line(tmp_path, bad):
    log = tmp_path / "a.log"
    log.write_bytes(GOOD + bad)
    with pytest.raises(ValueError, match=r"a\.log:2: "):
        read_frames(log)


@pytest.mark.parametrize("content", [b"", GOOD[:-1], GOOD.replace(b"\n", b"\r\n")])
def test_rejects_other_line_widths(tmp_path, content):
    log = tmp_path / "a.log"
    log.write_bytes(content)
    with pytest.raises(ValueError, match="46-byte lines"):
        read_frames(log)


def test_capture_must_be_in_the_metadata(tmp_path):
    (tmp_path / "a.log").write_bytes(GOOD)
    (tmp_path / "capture_metadata.json").write_text("{}")
    with pytest.raises(ValueError, match="not listed"):
        load_capture(tmp_path / "a.log")
