"""Deterministic scanners attach catalog policy ids to findings."""

import pytest

from engineering_guardian.analyzers.text_review import review_sources
from engineering_guardian.reporting.redaction import Redactor


def _findings(path: str, text: str):
    found, _truncated = review_sources([(path, text)], Redactor())
    return found


def _policy_ids(path: str, text: str) -> set[str]:
    ids: set[str] = set()
    for item in _findings(path, text):
        if item.policy_id:
            ids.add(item.policy_id)
        ids.update(item.policy_ids)
    return ids


@pytest.mark.parametrize(
    ("path", "text", "policy_id"),
    [
        (
            "src/token.js",
            "const sessionToken = Math.random().toString(36);\n",
            "security.secure-random-tokens",
        ),
        (
            "src/auth.ts",
            "const id = Math.random();\n",
            "security.secure-random-tokens",
        ),
        (
            "src/settings.py",
            'JWT_SECRET = "hardcoded-jwt-secret-value"\n',
            "security.jwt-secret-strength",
        ),
        (
            "src/settings.py",
            'SECRET_KEY = "hardcoded-app-secret-value"\n',
            "security.identity",
        ),
        (
            "src/settings.py",
            'API_KEY = "hardcoded-api-key-value"\n',
            "security.identity",
        ),
        (
            ".env",
            "JWT_SECRET=unquotedsecretvalue\n",
            "security.identity",
        ),
        (
            "src/routes.js",
            'app.post("/transfer", (req, res) => {\n'
            "  const user = req.cookies.session;\n"
            "  db.transfer(user, req.body.amount);\n"
            "});\n",
            "security.csrf",
        ),
        (
            "src/merge.js",
            "target[key] = source.__proto__;\n",
            "security.prototype-pollution",
        ),
        (
            "src/merge.js",
            "Object.constructor.prototype.admin = true;\n",
            "security.prototype-pollution",
        ),
        (
            "src/merge.js",
            "function merge(target, source) {\n"
            "  for (const key in source) {\n"
            "    target[key] = source[key];\n"
            "  }\n"
            "}\n",
            "security.prototype-pollution",
        ),
        (
            "next.config.js",
            "module.exports = { productionBrowserSourceMaps: true };\n",
            "security.source-map-exposure",
        ),
        (
            "src/preview.py",
            "requests.get(url)\n",
            "security.ssrf",
        ),
        (
            "src/preview.js",
            "fetch(url)\n",
            "security.ssrf",
        ),
        (
            "src/preview.ts",
            "axios.get(url)\n",
            "security.ssrf",
        ),
        (
            "src/preview.py",
            "httpx.get(url)\n",
            "security.ssrf",
        ),
        (
            "index.html",
            '<link href="https://fonts.googleapis.com/css2?family=Inter" rel="stylesheet">\n',
            "compliance.self-hosted-fonts",
        ),
        (
            "src/fonts.css",
            "@import url('https://fonts.gstatic.com/s/inter');\n",
            "compliance.self-hosted-fonts",
        ),
        (
            "src/Signup.tsx",
            '<input type="checkbox" defaultChecked /> marketing consent\n',
            "compliance.unticked-consent",
        ),
        (
            "src/Signup.tsx",
            '<input type="checkbox" checked={true} /> I agree to marketing\n',
            "compliance.unticked-consent",
        ),
        (
            "src/session.py",
            'response.set_cookie("session", value)\n',
            "security.application",
        ),
    ],
)
def test_scanner_finding_carries_the_catalog_policy_id(
    path: str, text: str, policy_id: str
) -> None:
    found = _findings(path, text)
    assert found, f"expected a finding for {path}"
    assert all(item.policy_id for item in found)
    assert policy_id in _policy_ids(path, text)


def test_math_random_outside_token_context_is_not_a_token_finding() -> None:
    ids = {item.id for item in _findings("src/chart.js", "const width = Math.random() * 10;\n")}
    assert not any(item.startswith("F-math-random") for item in ids)


def test_every_line_rule_finding_has_a_policy_id() -> None:
    found = _findings("src/app.py", 'password = "supersecretvalue"\n')
    secret = next(item for item in found if item.id.startswith("F-hardcoded-secret"))
    assert secret.policy_id == "security.identity"
    assert "security.jwt-secret-strength" in secret.policy_ids
