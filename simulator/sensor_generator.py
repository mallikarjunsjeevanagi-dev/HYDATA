"""Realistic sensor telemetry generators for simulated Smart City IoT devices."""

from __future__ import annotations

import math
import random
import time
from typing import Any


class SensorGenerator:
    """Produces realistic, smoothly varying readings for Smart City sensors."""

    def __init__(self, seed: int | None = None) -> None:
        self._rng = random.Random(seed)
        self._baselines = {
            "water_level": 145.0,   # cm in storm-water drainage channel
            "temperature": 28.5,    # Celsius ambient city monitoring
            "power": 112.0,         # kW substation feeder load
        }

    def generate(self, device_type: str, inject_anomaly: bool = False) -> dict[str, Any]:
        """Generate a realistic reading payload for the given sensor type."""
        phase = (time.time() % 300.0) / 300.0 * 2.0 * math.pi

        if device_type == "water_level":
            val = self._baselines["water_level"] + 18.0 * math.sin(phase) + self._rng.uniform(-4.5, 4.5)
            if inject_anomaly:
                val = self._rng.uniform(410.0, 480.0)
            return {
                "sensor_type": "water_level",
                "metric_name": "water_level",
                "value": round(max(5.0, val), 2),
                "unit": "cm",
            }

        if device_type == "temperature":
            val = self._baselines["temperature"] + 4.5 * math.sin(phase + 1.0) + self._rng.uniform(-0.8, 0.8)
            if inject_anomaly:
                val = self._rng.uniform(65.0, 82.0)
            return {
                "sensor_type": "temperature",
                "metric_name": "ambient_temperature",
                "value": round(val, 2),
                "unit": "C",
            }

        if device_type == "power":
            val = self._baselines["power"] + 25.0 * math.cos(phase) + self._rng.uniform(-6.0, 6.0)
            if inject_anomaly:
                val = self._rng.uniform(560.0, 720.0)
            return {
                "sensor_type": "power",
                "metric_name": "power_consumption",
                "value": round(max(1.0, val), 2),
                "unit": "kW",
            }

        raise ValueError(f"Unsupported simulated sensor type: {device_type}")
