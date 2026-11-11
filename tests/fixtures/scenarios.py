"""Submitted code for the five end-to-end scenarios. These are inputs, not results."""

from engineering_guardian.models.contracts import (
    ProjectProfile,
    ReviewInput,
    SkillRequest,
    TaskContext,
)
from engineering_guardian.models.enums import ApplicationType, DataSensitivity, RiskLevel

FASTAPI_APP = """
@app.get("/users")
def list_users(q: str):
    sql = f"SELECT * FROM users WHERE name = '{q}'"
    rows = []
    for table in ["users", "orders", "sessions"]:
        rows.append(db.execute(sql))
    return rows
"""

REACT_DASHBOARD = """
export function Dashboard({ items }) {
  return (
    <div onClick={() => load(items)} style={{ outline: "none" }}>
      <img src="/logo.png" />
      {items.map(item => <div>{item.name}</div>)}
      <div dangerouslySetInnerHTML={{ __html: item.bio }} />
    </div>
  );
}
"""

MCP_SERVER = """
def run_tool(command: str, token: str) -> str:
    if token == "hardcoded-token-value-not-a-real-secret":
        return subprocess.check_output(command, shell=True)
    return ""
"""

KUBERNETES = """
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
spec:
  template:
    spec:
      containers:
        - name: api
          image: myapp:latest
          securityContext:
            privileged: true
"""

SCENARIO_A = TaskContext(
    description="FastAPI endpoints interpolate SQL and load related rows inside a loop. Tests are missing.",
    project=ProjectProfile(
        name="orders-api",
        languages=["python"],
        frameworks=["fastapi", "postgresql"],
        application_type=ApplicationType.API,
        data_sensitivity=DataSensitivity.INTERNAL,
        deployment_environment="docker",
        repository_summary="src/app.py contains the route. tests/ is empty.",
    ),
    risk_level=RiskLevel.HIGH,
)

SCENARIO_B = TaskContext(
    description="React dashboard is hard to use on a phone, images have no alt text, and lists rerender too often.",
    project=ProjectProfile(
        name="ops-dashboard",
        languages=["typescript"],
        frameworks=["react"],
        application_type=ApplicationType.FRONTEND,
        deployment_environment="railway",
    ),
    risk_level=RiskLevel.MEDIUM,
)

SCENARIO_C = TaskContext(
    description="MCP server compares bearer tokens with equality and exposes a tool that runs a shell command.",
    project=ProjectProfile(
        name="unsafe-mcp",
        languages=["python"],
        frameworks=["mcp"],
        application_type=ApplicationType.MCP,
        deployment_environment="local",
    ),
    risk_level=RiskLevel.CRITICAL,
)

SCENARIO_D = TaskContext(
    description="Kubernetes deployment runs privileged, uses the latest tag, sets no resource limits, and has no probes.",
    project=ProjectProfile(
        name="billing",
        languages=["python"],
        frameworks=["kubernetes", "fastapi"],
        application_type=ApplicationType.SERVICE,
        deployment_environment="kubernetes",
    ),
    risk_level=RiskLevel.HIGH,
)

SCENARIO_E = SkillRequest(
    name="Python Quality Review",
    purpose="Review a Python change for typing, tests, and unsafe execution.",
    activation="the user asks for a Python quality review or a pull request touches Python services.",
    instructions=[
        "Read the diff and the project test command.",
        "Check types, lint, and tests that assert behavior.",
        "Reject eval, pickle, and shell=True unless the project already isolates that boundary.",
        "Report findings with file and line. Do not claim a file was read when it was not in the diff.",
    ],
    required_context=["The diff", "pyproject.toml test configuration"],
    verification=[
        "Run pytest and ruff on the changed package.",
        "Confirm each finding cites a line from the diff.",
    ],
    host="cursor",
    repeat_count=4,
    stable_workflow=True,
)


def review_for(task: TaskContext, path: str, content: str) -> ReviewInput:
    return ReviewInput(
        files=[{"path": path, "content": content}],
        project=task.project,
        risk_level=task.risk_level,
        task_category="",
    )
