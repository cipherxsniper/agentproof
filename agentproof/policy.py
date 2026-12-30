"""
agentproof.policy -- signed policy decisions gating an agent's actions.

A PolicyEngine holds a set of rules. Every check_action() call is
itself signed and appended to the log as a "policy_decision" event
BEFORE the caller is told whether the action is allowed -- so a denied
action is on record just as durably as an approved one.

It fails closed. A rule that raises, or that answers with anything other
than True or False, is a signed denial, whatever the rule or the engine's
default would have allowed. So is a context that cannot be written to the log.

This does not execute the action. It only decides. Enforcement is the
caller's responsibility: call check_action, and act only if .allowed is
True. A caller that never asks leaves no policy_decision entry, so a
reviewer should treat an action without one as unapproved.
"""

import inspect
import math
import re
from dataclasses import dataclass, field
from decimal import Decimal
from pathlib import Path
from typing import Callable, List, Optional, Union

from . import _format as F
from .core import sign_event


@dataclass
class PolicyRule:
    name: str
    # predicate(action_type, context) -> True if this rule's condition
    # is met. Rules are evaluated in order; the first rule whose
    # predicate returns True determines the outcome via `allow`.
    predicate: Callable[[str, dict], bool]
    allow: bool
    reason: str


@dataclass
class PolicyEngine:
    rules: List[PolicyRule] = field(default_factory=list)
    default_allow: bool = False
    default_reason: str = "no matching rule; default-deny"

    def add_rule(self, name: str, predicate: Callable[[str, dict], bool], allow: bool, reason: str):
        self.rules.append(PolicyRule(name, predicate, allow, reason))
        return self

    def evaluate(self, action_type: str, context: dict) -> "PolicyDecision":
        for rule in self.rules:
            try:
                hit = rule.predicate(action_type, context)
                if inspect.iscoroutine(hit):
                    hit.close()
                if not isinstance(hit, bool):
                    raise TypeError("a predicate must return True or False")
            except Exception as e:  # noqa: BLE001 - a rule that cannot decide must not allow
                # The message is left out: it often repeats the value.
                return PolicyDecision(allowed=False, rule_name=rule.name,
                                      reason=f"rule could not be evaluated ({type(e).__name__}); denied")
            if hit:
                return PolicyDecision(allowed=rule.allow, rule_name=rule.name, reason=rule.reason)
        return PolicyDecision(allowed=self.default_allow, rule_name=None, reason=self.default_reason)

    def check_action(
        self,
        log_path: Union[str, Path],
        action_type: str,
        context: dict,
        signing_key=None,
        keyfile=None,
        env_var: str = "AGENTPROOF_SIGNING_KEY",
        keyfile_env_var: str = "AGENTPROOF_KEYFILE",
    ) -> "PolicyDecision":
        """
        Evaluate the policy for action_type/context, sign and append a
        policy_decision event recording the outcome, and return the
        decision. Context is stored IN THE CLEAR so that a reviewer can see
        what was decided on and replay_log can re-check it: leave out, or
        commit to, anything that must stay private.
        """
        try:
            context = F.normalize(context)
            decision = self.evaluate(action_type, context)
        except F.FormatError:
            context = {"unrecordable": type(context).__name__}
            decision = PolicyDecision(allowed=False, rule_name=None, reason="context cannot be recorded as JSON; denied")
        sign_event(
            log_path, "policy_decision",
            {
                "action_type": action_type,
                "context": context,
                "allowed": decision.allowed,
                "rule_name": decision.rule_name,
                "reason": decision.reason,
            },
            signing_key=signing_key, keyfile=keyfile,
            env_var=env_var, keyfile_env_var=keyfile_env_var,
        )
        return decision


@dataclass
class PolicyDecision:
    allowed: bool
    rule_name: Optional[str]
    reason: str


def _amount(context: dict, field_name: str, minimum: Optional[float]):
    """The field as a finite number >= minimum, or None if it is absent. Raises (so: a denial) for anything else."""
    val = context.get(field_name)
    if val is None:
        return None
    if isinstance(val, bool) or not isinstance(val, (int, float, Decimal)):
        raise TypeError("amount is not a number")
    if not math.isfinite(val):
        raise ValueError("amount is not finite")
    if minimum is not None and val < minimum:
        raise ValueError("amount is below the allowed minimum")
    return val


def amount_under_threshold(threshold: float, field_name: str = "amount",
                           minimum: Optional[float] = 0) -> Callable[[str, dict], bool]:
    """
    Predicate factory: matches if minimum <= context[field_name] < threshold. An amount that is not a
    finite number, or is below minimum, is denied outright. minimum=None allows negative amounts.
    """
    def predicate(action_type: str, context: dict) -> bool:
        val = _amount(context, field_name, minimum)
        return val is not None and val < threshold
    return predicate


def amount_at_or_above_threshold(threshold: float, field_name: str = "amount",
                                 minimum: Optional[float] = 0) -> Callable[[str, dict], bool]:
    """Matches if context[field_name] >= threshold. Same checks as amount_under_threshold."""
    def predicate(action_type: str, context: dict) -> bool:
        val = _amount(context, field_name, minimum)
        return val is not None and val >= threshold
    return predicate


def _text(context: dict, field_name: str) -> Optional[str]:
    val = context.get(field_name)
    if val is not None and not isinstance(val, str):
        raise TypeError("field is not text")
    return val


def field_matches(field_name: str, pattern: str) -> Callable[[str, dict], bool]:
    """
    Predicate factory: matches if the WHOLE of context[field_name] matches a regex. "acct_9" does not
    match "acct_9_EVIL". For a prefix, use field_starts_with or end the pattern with ".*".
    """
    compiled = re.compile(pattern)

    def predicate(action_type: str, context: dict) -> bool:
        val = _text(context, field_name)
        return val is not None and compiled.fullmatch(val) is not None
    return predicate


def field_starts_with(field_name: str, prefix: str) -> Callable[[str, dict], bool]:
    """Predicate factory: matches if context[field_name] starts with this exact text."""
    if not prefix:
        raise ValueError("an empty prefix would match everything")

    def predicate(action_type: str, context: dict) -> bool:
        val = _text(context, field_name)
        return val is not None and val.startswith(prefix)
    return predicate
