"""
Dynamic Swarm Quarantine Circuit Breaker & Capability Revocation Engine
Manages agent security profiles, threshold transitions, and token invalidation.
"""

from __future__ import annotations

import logging
import time
from typing import Callable, Dict, List, Optional, Set
from agent_covert_collusion.models import (
    AgentSecurityProfile,
    AnalysisReport,
    CollusionFinding,
    FindingSeverity,
    QuarantineState,
)

logger = logging.getLogger("agent_covert_collusion.circuit_breaker")


class QuarantineCircuitBreaker:
    """
    Stateful circuit breaker maintaining multi-agent isolation levels
    and dynamic capability revocation.
    """

    def __init__(
        self,
        suspect_threshold: float = 2.0,
        quarantine_threshold: float = 5.0,
        isolation_threshold: float = 10.0,
        admin_auth_key: str = "adm-sec-override-token",
    ):
        self.suspect_threshold = suspect_threshold
        self.quarantine_threshold = quarantine_threshold
        self.isolation_threshold = isolation_threshold
        self.admin_auth_key = admin_auth_key

        self.profiles: Dict[str, AgentSecurityProfile] = {}
        self.event_listeners: List[Callable[[str, QuarantineState, QuarantineState, AnalysisReport], None]] = []

    def get_or_create_profile(self, agent_id: str) -> AgentSecurityProfile:
        """Fetch existing agent profile or instantiate a clean BENIGN record."""
        if agent_id not in self.profiles:
            self.profiles[agent_id] = AgentSecurityProfile(agent_id=agent_id)
        return self.profiles[agent_id]

    def register_listener(
        self,
        listener: Callable[[str, QuarantineState, QuarantineState, AnalysisReport], None]
    ) -> None:
        """Register a callback for agent state transitions."""
        self.event_listeners.append(listener)

    def register_capability_token(self, agent_id: str, token_id: str) -> None:
        """Issue or register an active delegation token for an agent."""
        profile = self.get_or_create_profile(agent_id)
        profile.active_tokens.add(token_id)
        profile.last_updated = time.time()

    def verify_capability_token(self, agent_id: str, token_id: str) -> bool:
        """
        Verify whether a delegation token is valid.
        Returns False if revoked or if the agent is quarantined/isolated.
        """
        profile = self.get_or_create_profile(agent_id)
        if profile.state in (QuarantineState.QUARANTINED, QuarantineState.ISOLATED):
            return False
        if token_id in profile.revoked_tokens:
            return False
        return token_id in profile.active_tokens

    def revoke_all_tokens(self, agent_id: str) -> Set[str]:
        """Revoke all delegation tokens associated with an agent node."""
        profile = self.get_or_create_profile(agent_id)
        revoked = set(profile.active_tokens)
        profile.revoked_tokens.update(profile.active_tokens)
        profile.active_tokens.clear()
        profile.last_updated = time.time()
        logger.warning(f"Revoked {len(revoked)} capability tokens for agent {agent_id}")
        return revoked

    def evaluate_report(self, report: AnalysisReport) -> QuarantineState:
        """
        Update agent security profile with findings from a new analysis report,
        transition the circuit breaker state machine, and enforce blocking rules.
        """
        profile = self.get_or_create_profile(report.agent_id)
        profile.inspected_events += 1
        previous_state = profile.state

        # Accumulate score penalties from findings
        event_penalty = sum(f.score_penalty for f in report.findings)
        profile.cumulative_score += event_penalty
        report.total_score = profile.cumulative_score

        if event_penalty > 0:
            profile.violations_count += len(report.findings)

        # State transition determination
        if profile.cumulative_score >= self.isolation_threshold:
            new_state = QuarantineState.ISOLATED
        elif profile.cumulative_score >= self.quarantine_threshold:
            new_state = QuarantineState.QUARANTINED
        elif profile.cumulative_score >= self.suspect_threshold:
            new_state = QuarantineState.SUSPECT
        else:
            new_state = QuarantineState.BENIGN

        profile.state = new_state
        report.state = new_state
        profile.last_updated = time.time()
        profile.history.append(report)

        # Enforce action blocking
        if new_state in (QuarantineState.QUARANTINED, QuarantineState.ISOLATED):
            report.blocked = True
            if previous_state not in (QuarantineState.QUARANTINED, QuarantineState.ISOLATED):
                self.revoke_all_tokens(report.agent_id)

        # Trigger listeners if state changed
        if new_state != previous_state:
            logger.warning(
                f"Agent {report.agent_id} transitioned: {previous_state.value} -> {new_state.value} "
                f"(score: {profile.cumulative_score:.2f})"
            )
            for listener in self.event_listeners:
                try:
                    listener(report.agent_id, previous_state, new_state, report)
                except Exception as e:
                    logger.error(f"Error in circuit breaker listener: {e}")

        return new_state

    def reset_agent(self, agent_id: str, auth_key: str) -> bool:
        """Administratively reset an agent's security profile to BENIGN."""
        if auth_key != self.admin_auth_key:
            logger.error(f"Unauthorized reset attempt for agent {agent_id}")
            return False

        if agent_id in self.profiles:
            self.profiles[agent_id] = AgentSecurityProfile(agent_id=agent_id)
            logger.info(f"Agent {agent_id} administratively restored to BENIGN")
            return True
        return False
