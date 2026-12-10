"""Response models. Field names match frontend/src/lib/analysis.ts exactly."""
from typing import List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field

Severity = Literal["safe", "suspicious", "dangerous"]
Category = Literal["content", "sender", "url", "attachment", "language"]


class Finding(BaseModel):
    id: str
    category: Category
    severity: Severity
    title: str
    explanation: str
    evidence: Optional[str] = None


class SenderAnalysis(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    from_: str = Field(alias="from")  # "from" is a Python keyword
    replyTo: Optional[str] = None
    returnPath: Optional[str] = None
    severity: Severity
    note: str


class UrlFinding(BaseModel):
    displayedText: str
    destination: str
    domain: str
    severity: Severity
    note: str


class AnalysisReport(BaseModel):
    verdict: Severity
    riskScore: int
    summary: str
    sender: Optional[SenderAnalysis] = None
    urls: List[UrlFinding]
    findings: List[Finding]
    recommendations: List[str]
    analyzedAt: str
