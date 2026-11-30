"""PCAP Hunter Database Module for Case Management."""

from app.database.models import IOC, Analysis, Case, CaseStatus, IOCType, Note, Severity


def __getattr__(name: str):
    """Load the facade lazily so the SQLite helper has no pipeline import cycle."""
    if name == "CaseRepository":
        from app.database.repository import CaseRepository

        return CaseRepository
    raise AttributeError(name)


__all__ = [
    "Case",
    "Analysis",
    "IOC",
    "Note",
    "CaseStatus",
    "Severity",
    "IOCType",
    "CaseRepository",
]
