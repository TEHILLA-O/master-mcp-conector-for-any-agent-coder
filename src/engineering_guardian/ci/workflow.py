"""Build a GitHub Actions workflow for the declared stack.

The workflow is text. Writing it into a repository is a separate review.
An instruction to an agent does not make the check required on the branch.
"""

from engineering_guardian.models.contracts import ProjectProfile
from engineering_guardian.policies.model import deployment_tokens, normalize_many

_LIMITATIONS = [
    "This file does not run until it is committed and the branch protection rule names the job.",
    "An instruction to the coding agent does not enforce the gate.",
    "Fork pull requests use the pull_request event. This workflow references no secrets.",
    "A missing scanner is not a successful scan. Do not cite a skipped step as a pass.",
    "The optional performance step does not record a measurement until the project command replaces it.",
]


def generate_workflow(
    project: ProjectProfile,
    *,
    include_performance: bool,
    include_sarif: bool,
) -> tuple[str, str, list[str], list[str], list[str]]:
    languages = normalize_many(project.languages)
    frameworks = normalize_many(project.frameworks)
    deployments = deployment_tokens(project.deployment_environment)
    permissions = ["contents: read"]
    if include_sarif:
        permissions.append("security-events: write")
    steps = ["      - uses: actions/checkout@v4"]
    if "python" in languages or "fastapi" in frameworks:
        steps.extend(
            [
                "      - uses: astral-sh/setup-uv@v5",
                "      - run: uv sync --extra dev",
                "      - run: uv run ruff check .",
                "      - run: uv run ruff format --check .",
                "      - run: uv run mypy src",
                "      - run: uv run pytest",
                "      - run: uv run bandit -q -r src",
                "      - run: uv run pip-audit",
            ]
        )
    if languages & {"javascript", "typescript"} or "react" in frameworks:
        steps.extend(
            [
                "      - uses: actions/setup-node@v4",
                "        with:",
                "          node-version: 22",
                "      - run: npm ci",
                "      - run: npm run lint",
                "      - run: npm test",
                "      - run: npm audit --audit-level=high",
            ]
        )
        if "typescript" in languages:
            steps.append("      - run: npx tsc --noEmit")
    if "terraform" in frameworks or "terraform" in deployments:
        steps.append("      - run: terraform validate")
    if "kubernetes" in frameworks or "kubernetes" in deployments:
        steps.append("      - run: kubectl apply --dry-run=client -f deploy")
    if include_sarif:
        steps.extend(
            [
                "      - name: semgrep",
                "        run: |",
                "          if command -v semgrep >/dev/null; then",
                "            semgrep scan --sarif --output semgrep.sarif .",
                "          else",
                '            echo "semgrep is not installed; this step is NOT_RUN"',
                "            exit 1",
                "          fi",
                "      - name: upload sarif",
                "        if: hashFiles('semgrep.sarif') != ''",
                "        uses: github/codeql-action/upload-sarif@v3",
                "        with:",
                "          sarif_file: semgrep.sarif",
            ]
        )
    if include_performance:
        steps.extend(
            [
                "      - name: performance",
                "        continue-on-error: true",
                '        run: echo "Replace this step with the project measurement command. It recorded nothing."',
            ]
        )
    permission_block = "\n".join(f"  {item}" for item in permissions)
    body = "\n".join(steps)
    yaml = (
        "name: engineering-quality\n"
        "on:\n"
        "  pull_request:\n"
        "  push:\n"
        "    branches: [main]\n"
        "permissions:\n"
        f"{permission_block}\n"
        "concurrency:\n"
        "  group: engineering-quality-${{ github.ref }}\n"
        "  cancel-in-progress: true\n"
        "jobs:\n"
        "  quality:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        f"{body}\n"
    )
    protection = [
        "Add the job `quality` as a required status check on the protected branch.",
        "Do not use pull_request_target with repository secrets for this workflow.",
        "A prompt, a skill, or a Guardian instruction does not replace that setting.",
    ]
    return (
        ".github/workflows/engineering-quality.yml",
        yaml,
        permissions,
        protection,
        list(_LIMITATIONS),
    )
