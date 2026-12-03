"""Synthetic multi-source flight data generator (ARCHITECTURE.md Section 4, 9.5)."""

import math
import random

from trace_engine.contracts.models import InternalRecord

SOURCES: tuple[str, ...] = ("FDR", "TELEMETRY", "NAVIGATION")
DEFAULT_START_TIMESTAMP = 1_700_000_000.0


def _flight_profile(progress: float) -> tuple[float, float]:
    """Return baseline (altitude_ft, speed_kt) for normalized flight progress in [0, 1]."""
    if progress < 0.25:
        ratio = progress / 0.25
        altitude = 1500.0 + 33500.0 * ratio
        speed = 220.0 + 240.0 * ratio
    elif progress <= 0.75:
        cruise_phase = (progress - 0.25) / 0.50
        altitude = 35000.0 + 120.0 * math.sin(cruise_phase * 2.0 * math.pi)
        speed = 460.0 + 4.0 * math.cos(cruise_phase * 2.0 * math.pi)
    else:
        ratio = (progress - 0.75) / 0.25
        altitude = 35000.0 - 33500.0 * ratio
        speed = 460.0 - 240.0 * ratio
    return altitude, speed


def generate(
    num_records: int,
    start_timestamp: float = DEFAULT_START_TIMESTAMP,
    seed: int = 42,
    clock_skew_ms: float = 100.0,
    sources: tuple[str, ...] = SOURCES,
) -> dict[str, list[InternalRecord]]:
    """Generate synchronized synthetic 1 Hz records per source (docs/SHARED_FORMATS.md).

    Noise and clock skew stay well inside default AuditRules tolerances so clean
    generated streams produce zero false alarms. Records are returned unchained
    (``prev_hash`` and ``hash`` empty) for ``recorder.chain_and_checkpoint``.
    """
    if num_records < 0:
        raise ValueError("num_records must be non-negative.")
    if clock_skew_ms < 0:
        raise ValueError("clock_skew_ms must be non-negative.")

    rng = random.Random(seed)
    half_skew_s = (clock_skew_ms / 1000.0) / 2.0
    streams: dict[str, list[InternalRecord]] = {sid: [] for sid in sources}
    denom = max(1, num_records - 1)

    for idx in range(num_records):
        seq = idx + 1
        base_alt, base_speed = _flight_profile(idx / denom)
        for sid in sources:
            jitter = rng.uniform(-half_skew_s, half_skew_s) if half_skew_s > 0 else 0.0
            ts = round(start_timestamp + seq + jitter, 3)
            alt = round(base_alt + rng.uniform(-5.0, 5.0), 2)
            spd = round(base_speed + rng.uniform(-0.5, 0.5), 2)
            streams[sid].append(
                InternalRecord(
                    sequence_no=seq,
                    timestamp=ts,
                    source_id=sid,
                    data={"altitude_ft": alt, "speed_kt": spd},
                    prev_hash="",
                    hash="",
                )
            )

    return streams
