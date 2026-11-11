"""In-process counters. They reset when the process restarts."""

import math
import threading
from collections import deque


class Metrics:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._requests = 0
        self._errors = 0
        self._durations: deque[float] = deque(maxlen=512)
        self._payloads: deque[int] = deque(maxlen=512)

    def record(self, duration_ms: float, *, error: bool, payload_bytes: int = 0) -> None:
        with self._lock:
            self._requests += 1
            if error:
                self._errors += 1
            self._durations.append(duration_ms)
            self._payloads.append(payload_bytes)

    def snapshot(self) -> dict[str, int | float | None]:
        with self._lock:
            samples = sorted(self._durations)
            payloads = sorted(self._payloads)
            return {
                "request_count": self._requests,
                "error_count": self._errors,
                "latency_ms_p50": _percentile(samples, 0.50),
                "latency_ms_p95": _percentile(samples, 0.95),
                "payload_bytes_p50": _percentile(payloads, 0.50),
            }


def _percentile(samples: list[float] | list[int], fraction: float) -> float | None:
    if not samples:
        return None
    index = min(len(samples) - 1, max(0, math.ceil(fraction * len(samples)) - 1))
    return round(float(samples[index]), 2)
