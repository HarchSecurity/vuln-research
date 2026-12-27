
"""Authorization gate for research modes."""
from __future__ import annotations

import enum
from dataclasses import dataclass


class ResearchMode(enum.Enum):
    PUBLIC_CVE = "public-cve"        # defensive analysis of published records
    ENGAGEMENT = "engagement"        # authorized target research


class AuthorizationError(Exception):
    pass


@dataclass
class AuthorizationGate:
    allow_public_cve: bool = True
    engagement_refs: tuple = ()      # e.g. ("SOW-2027-014",)

    @classmethod
    def default(cls) -> AuthorizationGate:
        return cls()

    def check(self, mode: ResearchMode, engagement_ref: str = "") -> None:
        if mode is ResearchMode.PUBLIC_CVE:
            if not self.allow_public_cve:
                raise AuthorizationError("public-cve research disabled on this gate")
            return
        if not engagement_ref:
            raise AuthorizationError(
                "engagement research requires a signed engagement reference")
        if engagement_ref not in self.engagement_refs:
            raise AuthorizationError(
                f"engagement {engagement_ref} is not registered on this gate")

    def run(self, mode: ResearchMode, fn, engagement_ref: str = ""):
        self.check(mode, engagement_ref)
        return fn()
