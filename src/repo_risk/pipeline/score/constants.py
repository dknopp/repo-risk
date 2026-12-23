"""Requirements, weights, thresholds and verdicts of the scorer."""

from __future__ import annotations

REQS = {
    "R1": "Supply chain",
    "R2": "Fraudulent / malicious commits",
    "R3": "Malware / spyware",
    "R4": "Project stability",
    "R5": "License commercial-friendliness",
    "R6": "Online reputation & reports",
    "R7": "Published security issues",
    "R8": "Contributor & maintainer governance",
}
SEV_POINTS = {"critical": 10.0, "high": 7.5, "medium": 5.0, "low": 2.5, "info": 0.0}
CONF = {"high": 1.0, "medium": 0.8, "low": 0.5}
WEIGHT = {"R1": 1.0, "R2": 1.0, "R3": 1.0, "R7": 0.9, "R4": 0.6, "R6": 0.6, "R8": 0.6}
CAP = {"R6": 6.9, "R8": 6.9}
GATES = {
    "known_malware",
    "malicious_code_confirmed",
    "artifact_code_not_in_tag",
    "install_script_added_in_patch",
    "release_tag_rewritten",
}
VALID_STATUS = {"flagged", "clean", "unassessable"}
# band thresholds: the worst finding sets the band (see band())
MODERATE_FROM, ELEVATED_FROM, HIGH_FROM = 2.75, 6.5, 9
# share of requirements assessed (less penalties) needed for High and Medium confidence
HIGH_CONFIDENCE_FROM, MEDIUM_CONFIDENCE_FROM = 0.85, 0.6
LICENSE_VERDICTS = {
    "permissive": "Commercial-friendly",
    "weak_copyleft": "Commercial-friendly with obligations",
    "strong_copyleft": "Restrictive if distributed",
    "network_copyleft": "Restrictive (incl. SaaS)",
    "source_available": "Not open source: commercial restrictions",
    "non_commercial": "Commercial use not permitted",
    "unknown": "Unknown: needs review",
}
LICENSE_CONCERNS = ("strong_copyleft", "network_copyleft", "source_available", "non_commercial")
