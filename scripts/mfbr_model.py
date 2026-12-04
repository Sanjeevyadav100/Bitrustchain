"""Paper-aligned Multifactor Bayesian Reputation (MFBR) model.

Time in SUMO traces is expressed in seconds. ``decay_time_unit`` converts
physical trace time to a normalized aging step so one second is not treated as
a complete reputation-aging epoch.
"""
import math
from dataclasses import dataclass
from typing import Dict, List, Optional, Set, Tuple

from scipy.stats import beta


@dataclass(frozen=True)
class InteractionRecord:
    v_i: str
    v_j: str
    timestamp: float
    success: bool


class FullMFBRModel:
    """Algorithms 1--4 in the paper, with observable indirect-trust usage."""

    def __init__(self, *, time_window: float = 150.0, decay_time_unit: float = 30.0,
                 penalty: float = 0.03, confidence_threshold: float = 0.7,
                 fusion_alpha: float = 0.7, recommendation_power: float = 1.0):
        # Table IV / equations in the paper. Timestamp unit is not specified.
        self.T = time_window
        self.decay_time_unit = decay_time_unit
        self.u = penalty
        self.gamma_theta = confidence_threshold
        self.alpha = fusion_alpha
        self.lam = 0.5
        self.p = recommendation_power  # Eq. (8), f(x) = x**p
        self.R0 = 0.5
        self.epsilon = 0.15
        self.theta_trust = 0.6
        self.theta_mal = 0.3

        self.bdc_records: List[InteractionRecord] = []
        self.rec_state: Dict[Tuple[str, str], Tuple[float, float, float]] = {}
        self.access_lists: Dict[str, Set[str]] = {}
        self._telemetry = {
            "evaluations": 0, "indirect_invocations": 0, "indirect_used": 0,
            "whitelist_size_total": 0, "recommender_total": 0,
            "fusion_weight_total": 0.0, "empty_whitelist": 0,
            "empty_recommenders": 0,
        }

    def add_interaction(self, v_i: str, v_j: str, timestamp: float, success: bool) -> None:
        self.bdc_records.append(InteractionRecord(v_i, v_j, timestamp, success))

    def _decay(self, elapsed: float) -> float:
        return math.exp(-self.lam * max(0.0, elapsed) / self.decay_time_unit)

    def _window_records(self, t_0: float) -> List[InteractionRecord]:
        return [r for r in self.bdc_records if t_0 - self.T <= r.timestamp <= t_0]

    def calculate_direct_reputation(self, v_i: str, v_j: str, t_0: float) -> Tuple[float, float, int]:
        history = [r for r in self._window_records(t_0) if r.v_i == v_i and r.v_j == v_j]
        if not history:
            return self.R0, 0.0, 0

        successes = failures = 0.0
        for record in history:
            if record.success:
                successes += self._decay(t_0 - record.timestamp)
            else:
                failures += self._decay(t_0 - record.timestamp)
        base = (successes + 1.0) / (successes + failures + 2.0)
        direct = base * math.exp(-self.u * failures)  # Eq. (5)
        # Beta(1,1) posterior matches the pseudocounts in Eq. (4).
        gamma = float(beta.cdf(min(1.0, direct + self.epsilon), successes + 1.0, failures + 1.0)
                      - beta.cdf(max(0.0, direct - self.epsilon), successes + 1.0, failures + 1.0))
        return direct, gamma, len(history)

    def update_access_list(self, v_i: str, t_0: float) -> Set[str]:
        whitelist = self.access_lists.setdefault(v_i, set())
        neighbors = {r.v_j for r in self._window_records(t_0) if r.v_i == v_i}
        for v_k in neighbors:
            state = self.rec_state.get((v_i, v_k))
            if state is None:
                continue
            score, confidence, updated_at = state
            adjusted_score = score * self._decay(t_0 - updated_at)
            if adjusted_score >= self.theta_trust and confidence >= self.gamma_theta:
                whitelist.add(v_k)
            elif adjusted_score < self.theta_mal:
                whitelist.discard(v_k)
        return whitelist

    def calculate_indirect_reputation(self, v_i: str, v_j: str, t_0: float) -> Optional[float]:
        self._telemetry["indirect_invocations"] += 1
        whitelist = self.update_access_list(v_i, t_0)
        self._telemetry["whitelist_size_total"] += len(whitelist)
        if not whitelist:
            self._telemetry["empty_whitelist"] += 1

        # Algorithm 3: only contemporaneous interactions can recommend.
        records = self._window_records(t_0)
        i_neighbors = {r.v_j for r in records if r.v_i == v_i}
        j_interactors = {r.v_i for r in records if r.v_j == v_j}
        recommenders = i_neighbors & j_interactors & whitelist
        self._telemetry["recommender_total"] += len(recommenders)
        if not recommenders:
            self._telemetry["empty_recommenders"] += 1
            return None

        recommendations = []
        for v_k in recommenders:
            state = self.rec_state.get((v_k, v_j))
            if state is not None:
                recommendations.append(state[0] ** self.p)  # Eq. (8)
        return sum(recommendations) / len(recommendations) if recommendations else None

    def evaluate_trust(self, v_i: str, v_j: str, t_0: float, use_indirect: bool = True) -> Tuple[float, float]:
        self._telemetry["evaluations"] += 1
        direct, gamma, direct_count = self.calculate_direct_reputation(v_i, v_j, t_0)
        final = direct
        if use_indirect and (direct_count == 0 or gamma < self.gamma_theta):
            indirect = self.calculate_indirect_reputation(v_i, v_j, t_0)
            if indirect is not None:
                weight = self.alpha ** direct_count if direct_count else 1.0
                final = (1.0 - weight) * direct + weight * indirect if direct_count else indirect
                self._telemetry["indirect_used"] += 1
                self._telemetry["fusion_weight_total"] += weight
        self.rec_state[(v_i, v_j)] = (final, gamma, t_0)
        return final, gamma

    def telemetry(self) -> Dict[str, float]:
        """Audit counters proving whether indirect trust is actually used."""
        calls = self._telemetry["indirect_invocations"]
        used = self._telemetry["indirect_used"]
        return {
            **self._telemetry,
            "avg_whitelist_size": self._telemetry["whitelist_size_total"] / calls if calls else 0.0,
            "avg_recommenders": self._telemetry["recommender_total"] / calls if calls else 0.0,
            "avg_fusion_weight": self._telemetry["fusion_weight_total"] / used if used else 0.0,
            "indirect_use_rate": used / self._telemetry["evaluations"] if self._telemetry["evaluations"] else 0.0,
        }
