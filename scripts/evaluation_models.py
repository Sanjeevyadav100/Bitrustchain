"""Attack schedules and paper-aligned reputation baselines for evaluation."""
from dataclasses import dataclass
import random
from typing import Dict

from mfbr_model import FullMFBRModel


@dataclass(frozen=True)
class AttackConfig:
    camouflage_honest_interactions: int = 15
    on_off_burst: int = 5
    random_failure_probability: float = 0.60


class AttackScheduler:
    """Section VI-B behavior schedules; state is per malicious target vehicle."""
    def __init__(self, attack_type: str, seed: int, config: AttackConfig = AttackConfig()):
        if attack_type not in {"on_off", "camouflage", "random"}:
            raise ValueError("attack_type must be on_off, camouflage, or random")
        self.attack_type, self.config = attack_type, config
        self.rng = random.Random(seed)
        self.counts: Dict[str, int] = {}

    def outcome(self, target: str, malicious: bool) -> bool:
        if not malicious:
            return True
        n = self.counts.get(target, 0)
        self.counts[target] = n + 1
        if self.attack_type == "on_off":
            return (n // self.config.on_off_burst) % 2 == 0
        if self.attack_type == "camouflage":
            return n < self.config.camouflage_honest_interactions
        return self.rng.random() >= self.config.random_failure_probability


class RFSNStyleModel(FullMFBRModel):
    """Static Beta baseline: no aging, penalty, confidence gate, or indirect trust."""
    def __init__(self):
        super().__init__(time_window=float("inf"), decay_time_unit=1.0, penalty=0.0)

    def calculate_direct_reputation(self, v_i, v_j, t_0):
        history = [r for r in self.bdc_records if r.v_i == v_i and r.v_j == v_j and r.timestamp <= t_0]
        if not history:
            return self.R0, 0.0, 0
        successes = sum(r.success for r in history)
        failures = len(history) - successes
        return (successes + 1.0) / (successes + failures + 2.0), 1.0, len(history)

    def evaluate_trust(self, v_i, v_j, t_0, use_indirect=True):
        score, confidence, _ = self.calculate_direct_reputation(v_i, v_j, t_0)
        self.rec_state[(v_i, v_j)] = (score, confidence, t_0)
        return score, confidence


class BTMSStyleModel(FullMFBRModel):
    """Bayesian baseline with linear aging, deliberately excluding MFBR features."""
    def __init__(self, aging_horizon: float = 150.0):
        super().__init__(time_window=aging_horizon, penalty=0.0)

    def calculate_direct_reputation(self, v_i, v_j, t_0):
        history = [r for r in self._window_records(t_0) if r.v_i == v_i and r.v_j == v_j]
        if not history:
            return self.R0, 0.0, 0
        successes = failures = 0.0
        for r in history:
            weight = max(0.0, 1.0 - (t_0 - r.timestamp) / self.T)
            successes += weight if r.success else 0.0
            failures += weight if not r.success else 0.0
        return (successes + 1.0) / (successes + failures + 2.0), 1.0, len(history)

    def evaluate_trust(self, v_i, v_j, t_0, use_indirect=True):
        score, confidence, _ = self.calculate_direct_reputation(v_i, v_j, t_0)
        self.rec_state[(v_i, v_j)] = (score, confidence, t_0)
        return score, confidence
