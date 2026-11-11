"""Write sample requests and a quality report from the live service.

Run from the repository root:

    uv run python examples/render_examples.py
"""

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tests.fixtures.scenarios import FASTAPI_APP, SCENARIO_A, SCENARIO_E, review_for

from engineering_guardian.models.contracts import EvidenceQuery  # noqa: E402
from engineering_guardian.models.enums import RiskLevel
from engineering_guardian.orchestration.service import GuardianService

REQUESTS = ROOT / "examples" / "sample_requests"
REPORTS = ROOT / "examples" / "reports"


def main() -> None:
    service = GuardianService()
    REQUESTS.mkdir(parents=True, exist_ok=True)
    REPORTS.mkdir(parents=True, exist_ok=True)
    review = review_for(SCENARIO_A, "src/app.py", FASTAPI_APP)
    payload = {
        "note": (
            "Produced by GuardianService from tests/fixtures/scenarios.py. "
            "Findings are pattern matches. No benchmark was measured."
        ),
        "start_task": service.start_task(SCENARIO_A).model_dump(mode="json"),
        "review_changes": service.review_changes(review).model_dump(mode="json"),
        "review_performance": service.review_performance(review).model_dump(mode="json"),
        "evidence_without_results": service.evaluate_evidence(
            EvidenceQuery(
                project=SCENARIO_A.project,
                task_category="security",
                risk_level=RiskLevel.HIGH,
                evidence=[],
            )
        ).model_dump(mode="json"),
        "skill_proposal": service.generate_skill(SCENARIO_E).model_dump(mode="json"),
    }
    (REPORTS / "scenario_a_quality_report.json").write_text(
        json.dumps(payload, indent=2) + "\n",
        encoding="utf-8",
    )
    (REQUESTS / "scenario_a_start_task.json").write_text(
        json.dumps(SCENARIO_A.model_dump(mode="json"), indent=2) + "\n",
        encoding="utf-8",
    )
    (REQUESTS / "scenario_a_review.json").write_text(
        json.dumps(review.model_dump(mode="json"), indent=2) + "\n",
        encoding="utf-8",
    )


if __name__ == "__main__":
    main()
