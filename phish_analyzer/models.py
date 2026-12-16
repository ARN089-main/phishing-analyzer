"""Shared data structure for every security finding produced by the analyzer."""

from dataclasses import dataclass


@dataclass
class Finding:
    rule_id: str
    category: str
    title: str
    severity: str       # low | medium | high
    points: int
    evidence: str
    explanation: str
    mitre: str = ""
