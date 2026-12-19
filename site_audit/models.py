"""Data structures shared by checks and reports."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field

SEVERITIES = ("critical", "high", "medium", "low", "info")
SEVERITY_RANK = {name: i for i, name in enumerate(SEVERITIES)}
PENALTY = {"critical": 30, "high": 15, "medium": 7, "low": 2, "info": 0}


@dataclass
class Finding:
    id: str
    severity: str
    category: str
    title: str
    detail: str
    fix: str
    evidence: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Report:
    target: str
    final_url: str
    started: str
    duration: float = 0.0
    findings: list[Finding] = field(default_factory=list)
    passed: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    meta: dict = field(default_factory=dict)

    def sorted_findings(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: (SEVERITY_RANK[f.severity], f.category, f.id))

    def counts(self) -> dict[str, int]:
        out = {s: 0 for s in SEVERITIES}
        for f in self.findings:
            out[f.severity] += 1
        return out

    @property
    def score(self) -> int:
        score = 100 - sum(PENALTY[f.severity] for f in self.findings)
        if any(f.severity == "critical" for f in self.findings):
            score = min(score, 50)
        return max(0, score)

    @property
    def grade(self) -> str:
        s = self.score
        if s >= 90:
            return "A"
        if s >= 80:
            return "B"
        if s >= 70:
            return "C"
        if s >= 55:
            return "D"
        return "F"

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "final_url": self.final_url,
            "started": self.started,
            "duration_seconds": round(self.duration, 2),
            "score": self.score,
            "grade": self.grade,
            "counts": self.counts(),
            "findings": [f.to_dict() for f in self.sorted_findings()],
            "passed": self.passed,
            "notes": self.notes,
            "meta": self.meta,
        }
