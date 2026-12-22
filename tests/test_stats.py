import math
from pathlib import Path

import numpy as np
import pytest

from cansentry.cli import main
from cansentry.stats import id_stats

ATTACKS = Path(__file__).parent / "fixtures" / "road" / "attacks"


def test_periods_are_per_id():
    # 0x100 every 10 ms, 0x200 every 25 ms
    time_us = np.array([0, 5_000, 10_000, 20_000, 30_000, 30_000, 55_000])
    can_id = np.array([0x100, 0x200, 0x100, 0x100, 0x100, 0x200, 0x200], np.uint16)
    fast, slow = id_stats(time_us, can_id)
    assert (fast.can_id, fast.frames, fast.period_ms) == (0x100, 4, 10.0)
    assert (slow.can_id, slow.frames, slow.period_ms) == (0x200, 3, 25.0)


def test_spread():
    time_us = np.cumsum([0] + [10_000] * 90 + [50_000] * 10)
    (stats,) = id_stats(time_us, np.full(101, 0x100, np.uint16))
    assert (stats.period_p5_ms, stats.period_ms, stats.period_p95_ms) == (10.0, 10.0, 50.0)


def test_id_seen_once_has_no_period():
    (stats,) = id_stats(np.array([0]), np.array([0x100], np.uint16))
    assert math.isnan(stats.period_ms)


def test_command_describes_the_attack(capsys):
    main(["stats", str(ATTACKS / "correlated_signal_attack_1.log"), "--top", "1"])
    out = capsys.readouterr().out
    assert "injected frames on ID 6E0, 9.192 s to 30.050 s" in out
    assert len(out.splitlines()) == 6


def test_command_handles_unlabelled_capture(capsys):
    main(["stats", str(ATTACKS / "accelerator_attack_drive_1.log")])
    assert "no per-frame labels" in capsys.readouterr().out


def test_missing_file_is_a_clean_error(capsys):
    with pytest.raises(SystemExit) as exit_info:
        main(["stats", str(ATTACKS / "nope.log")])
    assert exit_info.value.code == 1
    assert "nope.log" in capsys.readouterr().err
