"""Positive allowlist shared by the private detector and the team API."""
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, model_validator

from analyzer import RULES
from behavior import POLICY

RULE_NAMES = [r[0] for r in RULES] + [POLICY[i][0] for i in range(17, 41)]
Count = Annotated[int, Field(ge=0, le=10000)]


class Summary(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    high: Count
    medium: Count
    low: Count
    categories: list[Annotated[int, Field(ge=1, le=40)]] = Field(default_factory=list, max_length=40)

    @model_validator(mode="after")
    def consistent(self):
        if self.categories != sorted(set(self.categories)) or len(self.categories) > self.high+self.medium+self.low:
            raise ValueError("Invalid categories")
        return self


def summarize(findings, categories=False):
    counts = findings.priority.value_counts()
    ids = sorted({RULE_NAMES.index(name)+1 for name in findings.rule}) if categories else []
    return Summary(high=int(counts.get("High", 0)), medium=int(counts.get("Medium", 0)),
                   low=int(counts.get("Low", 0)), categories=ids).model_dump()
