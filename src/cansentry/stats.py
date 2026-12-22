"""Per-ID timing statistics for a capture."""

from typing import NamedTuple

import numpy as np

from cansentry.road import FILLER_ID, Capture


class IdStats(NamedTuple):
    can_id: int
    frames: int
    period_ms: float  # median gap between frames, nan if the ID was only seen once
    period_p5_ms: float
    period_p95_ms: float


def id_stats(time_us: np.ndarray, can_id: np.ndarray) -> list[IdStats]:
    """Return one entry per ID, busiest first."""
    # A stable sort groups the IDs and keeps each group in time order.
    order = np.argsort(can_id, kind="stable")
    ids, starts = np.unique(can_id[order], return_index=True)
    stats = []
    for id_, times in zip(ids, np.split(time_us[order], starts[1:]), strict=True):
        gaps_ms = np.diff(times) / 1000
        p5, median, p95 = np.percentile(gaps_ms, [5, 50, 95]) if gaps_ms.size else [np.nan] * 3
        stats.append(IdStats(int(id_), len(times), float(median), float(p5), float(p95)))
    return sorted(stats, key=lambda s: (-s.frames, s.can_id))


def summarize(capture: Capture, top: int | None = None) -> str:
    seconds = capture.time_us[-1] / 1e6
    frames = len(capture.time_us)
    real = capture.can_id != FILLER_ID
    stats = id_stats(capture.time_us[real], capture.can_id[real])

    lines = [
        capture.name,
        f"  {frames} frames in {seconds:.1f} s, {len(stats)} IDs, {frames - real.sum()} filler",
        f"  {_describe_attack(capture)}",
        "",
        "   ID   frames  period ms     p5    p95",
    ]
    for s in stats[:top]:
        lines.append(
            f"  {s.can_id:03X} {s.frames:8d} {s.period_ms:10.2f} "
            f"{s.period_p5_ms:6.2f} {s.period_p95_ms:6.2f}"
        )
    return "\n".join(lines)


def _describe_attack(capture: Capture) -> str:
    if capture.injected is None:
        return "attack with no per-frame labels"
    if not capture.injected.any():
        return "no injected frames"
    times = capture.time_us[capture.injected] / 1e6
    ids = np.unique(capture.can_id[capture.injected])
    target = f"ID {ids[0]:03X}" if len(ids) == 1 else f"{len(ids)} IDs"
    return f"{len(times)} injected frames on {target}, {times[0]:.3f} s to {times[-1]:.3f} s"
