import pytest

from cansentry.candump import Frame, parse_line, read_log


def test_standard_frame():
    assert parse_line("(1436509052.249713) can0 044#2A366C2BBA\n") == Frame(
        time=1436509052.249713,
        can_id=0x044,
        dlc=5,
        data=bytes.fromhex("2A366C2BBA"),
        channel="can0",
    )


def test_extended_id():
    frame = parse_line("(1.000000) can0 18FEF100#FFFF")
    assert frame.can_id == 0x18FEF100
    assert frame.extended


def test_8_digit_id_is_extended_even_when_small():
    assert parse_line("(1.000000) can0 00000044#").extended


def test_empty_payload():
    frame = parse_line("(1.000000) can0 7FF#")
    assert frame.dlc == 0
    assert frame.data == b""


@pytest.mark.parametrize(("payload", "dlc"), [("R", 0), ("R8", 8)])
def test_remote_frame(payload, dlc):
    frame = parse_line(f"(1.000000) can0 123#{payload}")
    assert frame.remote
    assert frame.dlc == dlc
    assert frame.data == b""


def test_road_filler_frame():
    frame = parse_line("(1080000000.013545) can0 FFF#0000000000000000")
    assert frame.can_id == 0xFFF
    assert not frame.extended


def test_direction_suffix():
    assert parse_line("(1.000000) can0 123#AB R").data == b"\xab"


@pytest.mark.parametrize(
    "line",
    [
        "",
        "(1.000000) can0 123#ABC",  # half a byte
        "(1.000000) can0 123#112233445566778899",  # 9 bytes
        "(1.000000) can0 123##1AABB",  # CAN FD
        "(1.000000) can0 20000004#0000000000000000",  # error frame
        "can0 123#00",
    ],
)
def test_rejects_bad_lines(line):
    with pytest.raises(ValueError):
        parse_line(line)


def test_read_log_skips_blank_lines(tmp_path):
    log = tmp_path / "a.log"
    log.write_text("(1.000000) can0 123#01\n\n(1.010000) can0 124#02\n")
    assert [f.can_id for f in read_log(log)] == [0x123, 0x124]


def test_read_log_reports_line_number(tmp_path):
    log = tmp_path / "a.log"
    log.write_text("(1.000000) can0 123#01\ngarbage\n")
    with pytest.raises(ValueError, match=r"a\.log:2: "):
        list(read_log(log))
