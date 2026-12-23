"""Read a SARIF document the coding agent already produced.

Results are copied from the document. A missing run does not become a clean scan.
"""

import hashlib
import json
from typing import cast

from engineering_guardian.models.contracts import Finding
from engineering_guardian.models.enums import Confidence, FindingOrigin, Severity
from engineering_guardian.reporting.redaction import Redactor

_LEVELS = {
    "error": Severity.HIGH,
    "warning": Severity.MEDIUM,
    "note": Severity.LOW,
    "none": Severity.INFO,
}


def parse_sarif(text: str, redactor: Redactor) -> tuple[list[Finding], list[str], bool | None]:
    """Return findings, notes, and whether an invocation reported success.

    The third value is False when the document says execution failed, True when
    it says execution succeeded, and None when the document does not say.
    """

    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError("SARIF is not valid JSON.") from exc
    if not isinstance(payload, dict):
        raise ValueError("SARIF root must be a JSON object.")
    runs = payload.get("runs")
    if not isinstance(runs, list) or not runs:
        return [], ["The SARIF document has no runs. No findings were created."], False
    findings: list[Finding] = []
    notes: list[str] = [
        "SARIF suppressions are not applied. A suppressed result is still reported."
    ]
    executed: bool | None = None
    for run in runs:
        if not isinstance(run, dict):
            raise ValueError("A SARIF run must be a JSON object.")
        record = cast(dict[str, object], run)
        success = _execution_succeeded(record.get("invocations"))
        if success is False:
            executed = False
            notes.append(
                "A SARIF invocation reports that the tool did not succeed. "
                "Results from that run were ignored."
            )
            continue
        if success is True:
            executed = executed is not False
        tool = _tool_name(record.get("tool"))
        results = record.get("results")
        if results is None:
            continue
        if not isinstance(results, list):
            raise ValueError("SARIF results must be a list.")
        for result in results:
            if isinstance(result, dict):
                findings.append(_finding(cast(dict[str, object], result), tool, redactor))
    if len(findings) > 100:
        notes.append("Only the first 100 SARIF results were kept.")
        findings = findings[:100]
    return findings, notes, executed


def _execution_succeeded(invocations: object) -> bool | None:
    if invocations is None:
        return None
    if not isinstance(invocations, list):
        raise ValueError("SARIF invocations must be a list.")
    if not invocations:
        return None
    saw = False
    for item in invocations:
        if not isinstance(item, dict):
            continue
        if "executionSuccessful" not in item:
            continue
        saw = True
        if item.get("executionSuccessful") is not True:
            return False
    return True if saw else None


def _tool_name(tool: object) -> str:
    if not isinstance(tool, dict):
        return "sarif"
    driver = tool.get("driver")
    if isinstance(driver, dict):
        name = driver.get("name")
        if isinstance(name, str) and name.strip():
            return name.strip()[:80]
    return "sarif"


def _finding(result: dict[str, object], tool: str, redactor: Redactor) -> Finding:
    rule = result.get("ruleId")
    rule_id = rule.strip() if isinstance(rule, str) and rule.strip() else "sarif-result"
    message = result.get("message")
    text = ""
    if isinstance(message, dict) and isinstance(message.get("text"), str):
        text = message["text"]
    elif isinstance(message, str):
        text = message
    path, line = _location(result.get("locations"))
    excerpt = redactor.clean(text.strip()) or f"{tool} reported {rule_id}"
    if len(excerpt) > 160:
        excerpt = excerpt[:157] + "..."
    level = result.get("level")
    severity = _LEVELS.get(level, Severity.MEDIUM) if isinstance(level, str) else Severity.MEDIUM
    identity = f"{tool}|{rule_id}|{path}|{line}|{excerpt}"
    digest = hashlib.sha256(identity.encode()).hexdigest()[:10]
    return Finding(
        id=f"F-{rule_id}-{digest}",
        severity=severity,
        category="security" if severity in {Severity.HIGH, Severity.CRITICAL} else "quality",
        file=path,
        line=line,
        evidence=excerpt,
        explanation=f"{tool} reported this result in the submitted SARIF. Guardian did not re-run the tool.",
        recommended_fix="Fix the cited location, re-run the same tool, and submit the new SARIF.",
        verification=f"Re-run {tool} and confirm this result is gone.",
        confidence=Confidence.HIGH,
        limitations="This finding exists only because it was present in the submitted SARIF.",
        origin=FindingOrigin.DETERMINISTIC,
        policy_id="security.supply-chain",
        policy_ids=["security.supply-chain"],
    )


def _location(locations: object) -> tuple[str | None, int | None]:
    if not isinstance(locations, list) or not locations or not isinstance(locations[0], dict):
        return None, None
    physical = locations[0].get("physicalLocation")
    if not isinstance(physical, dict):
        return None, None
    artifact = physical.get("artifactLocation")
    region = physical.get("region")
    path = artifact.get("uri") if isinstance(artifact, dict) else None
    line = region.get("startLine") if isinstance(region, dict) else None
    return (
        path if isinstance(path, str) else None,
        line if isinstance(line, int) else None,
    )
