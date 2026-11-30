"""Heuristic review of text the caller actually submitted."""

import hashlib
import re
from collections.abc import Iterable
from dataclasses import dataclass

from engineering_guardian.models.contracts import Finding
from engineering_guardian.models.enums import SEVERITY_RANK, Confidence, FindingOrigin, Severity
from engineering_guardian.reporting.redaction import Redactor

_MAX_FINDINGS = 100
_EXCERPT = 160

_STANDARD_LIMIT = (
    "This is a pattern match on the submitted line. It is not a proof that the "
    "surrounding code is safe, and files that were not submitted were not read."
)


@dataclass(frozen=True)
class LineRule:
    rule_id: str
    severity: Severity
    category: str
    pattern: re.Pattern[str]
    explanation: str
    recommended_fix: str
    verification: str
    confidence: Confidence
    extensions: frozenset[str] | None = None


def _rule(
    rule_id: str,
    severity: Severity,
    category: str,
    pattern: str,
    explanation: str,
    recommended_fix: str,
    verification: str,
    confidence: Confidence = Confidence.HIGH,
    extensions: frozenset[str] | None = None,
) -> LineRule:
    return LineRule(
        rule_id=rule_id,
        severity=severity,
        category=category,
        pattern=re.compile(pattern, re.IGNORECASE),
        explanation=explanation,
        recommended_fix=recommended_fix,
        verification=verification,
        confidence=confidence,
        extensions=extensions,
    )


_CODE = frozenset({".py", ".js", ".jsx", ".ts", ".tsx", ".go", ".rb", ".php", ".java"})
_UI = frozenset({".js", ".jsx", ".ts", ".tsx", ".html", ".vue", ".css"})
_PY = frozenset({".py"})

LINE_RULES: tuple[LineRule, ...] = (
    _rule(
        "sql-interpolation",
        Severity.HIGH,
        "security",
        r"f['\"][^'\"]*\b(select|insert|update|delete)\b|execute\(\s*f['\"]|(select|insert|update|delete)\b[^;\n]{0,80}\+\s*\w+",
        "Untrusted input appears to be interpolated into a query.",
        "Pass values as bound parameters. Keep the SQL text constant.",
        "Add a test that a quote in the input does not change the query structure.",
        extensions=_CODE,
    ),
    _rule(
        "shell-true",
        Severity.CRITICAL,
        "security",
        r"shell\s*=\s*True|\bos\.system\s*\(|\bsubprocess\.(?:call|run|Popen|check_output)\s*\(\s*[^)\n]*\+",
        "A shell is being invoked in a way that can execute attacker-controlled text.",
        "Call the program with an argument list and no shell. Allowlist the executable.",
        "Review the call site and reject a test input that contains shell metacharacters.",
        extensions=_CODE | frozenset({".sh"}),
    ),
    _rule(
        "dangerous-eval",
        Severity.CRITICAL,
        "security",
        r"\beval\s*\(|\bexec\s*\(|pickle\.loads\s*\(|yaml\.load\s*\(",
        "Dynamic execution or an unsafe deserializer is present.",
        "Remove eval/exec. Use yaml.safe_load or a schema parser. Do not unpickle untrusted bytes.",
        "Confirm the replacement parser rejects the previous payload.",
        extensions=_CODE,
    ),
    _rule(
        "unsafe-html",
        Severity.HIGH,
        "security",
        r"dangerouslySetInnerHTML|\.innerHTML\s*=|document\.write\s*\(",
        "HTML is being written from a string, which is a cross-site scripting sink.",
        "Render text through the framework. If HTML is required, sanitize it with a reviewed allowlist.",
        "Add a case whose input contains a script tag and confirm it is not executed.",
        extensions=_UI,
    ),
    _rule(
        "hardcoded-secret",
        Severity.CRITICAL,
        "security",
        r"\b(api[_-]?key|secret|password|passwd|token|authorization)\b\s*[:=]\s*['\"][^'\"]{8,}['\"]",
        "A credential appears to be assigned in source.",
        "Read the secret from the environment or a secret manager and rotate the exposed value.",
        "Search the diff for the name and confirm the value is no longer present.",
    ),
    _rule(
        "token-equality",
        Severity.HIGH,
        "security",
        r"\b(token|secret|password|api[_-]?key)\b\s*==\s*['\"][^'\"]+['\"]",
        "A secret is compared with ordinary string equality.",
        "Compare a digest with hmac.compare_digest, or verify a signed token.",
        "Confirm a wrong token of a different length is rejected and the value is not logged.",
        confidence=Confidence.MEDIUM,
    ),
    _rule(
        "insecure-tls",
        Severity.HIGH,
        "security",
        r"verify\s*=\s*False|NODE_TLS_REJECT_UNAUTHORIZED|rejectUnauthorized\s*:\s*false",
        "TLS certificate verification is disabled.",
        "Restore verification. Pin a certificate only when the private endpoint requires it.",
        "The call fails against an invalid certificate in a negative test.",
    ),
    _rule(
        "wildcard-cors",
        Severity.MEDIUM,
        "security",
        r"allow_origins\s*=\s*\[\s*['\"]\*['\"]\s*\]|Access-Control-Allow-Origin['\"]?\s*[:=]\s*['\"]\*['\"]",
        "Any website can call this API from a browser.",
        "Allowlist the origins that serve the application.",
        "A request from an unlisted Origin is rejected.",
        confidence=Confidence.MEDIUM,
    ),
    _rule(
        "weak-hash",
        Severity.MEDIUM,
        "security",
        r"hashlib\.(md5|sha1)\s*\(",
        "MD5 or SHA-1 is being used. Neither is a password hash.",
        "Use a password hashing function such as bcrypt, scrypt, or argon2 for passwords.",
        "Confirm the stored verifier is not a raw MD5 or SHA-1 digest.",
        confidence=Confidence.MEDIUM,
        extensions=_PY,
    ),
    _rule(
        "jwt-none",
        Severity.CRITICAL,
        "security",
        r"algorithms?\s*=\s*\[\s*['\"]none['\"]\s*\]",
        "A JWT algorithm of 'none' accepts an unsigned token.",
        "Allow only the specific asymmetric or HMAC algorithm this service issues.",
        "An unsigned token is rejected.",
    ),
    _rule(
        "browser-token-storage",
        Severity.HIGH,
        "security",
        r"localStorage\.setItem\(\s*['\"][^'\"]*(token|secret|password|session)",
        "A credential is being written to browser storage that script can read.",
        "Keep the session in an HttpOnly, Secure cookie, or keep the token in memory.",
        "The storage key is absent after login.",
        extensions=_UI,
    ),
    _rule(
        "bare-except",
        Severity.MEDIUM,
        "quality",
        r"except\s*:\s*(pass|continue|return)|except\s+Exception\s*:\s*pass",
        "An exception is discarded, which hides the failure.",
        "Catch the specific error and return or log a handled result.",
        "A test forces that error and observes the handled response.",
        extensions=_PY,
    ),
    _rule(
        "debug-enabled",
        Severity.MEDIUM,
        "security",
        r"\bdebug\s*=\s*True\b|app\.run\([^)]*debug\s*=\s*True",
        "Debug mode is enabled in source that may be deployed.",
        "Make debug a development-only setting that production configuration rejects.",
        "The production configuration loads with debug off.",
        confidence=Confidence.MEDIUM,
        extensions=_PY,
    ),
    _rule(
        "select-star",
        Severity.LOW,
        "performance",
        r"\bselect\s+\*",
        "The query returns every column.",
        "Select the columns the caller uses, after a measurement shows this query matters.",
        "The query text in the diff lists explicit columns.",
        confidence=Confidence.MEDIUM,
    ),
    _rule(
        "missing-img-alt",
        Severity.MEDIUM,
        "accessibility",
        r"<img\b(?![^>]*\balt=)[^>]*>",
        "An image has no alt attribute.",
        'Add alt text that describes the image, or alt="" when it is decorative.',
        "The accessibility checker no longer reports the image.",
        extensions=_UI,
    ),
    _rule(
        "click-without-keyboard",
        Severity.HIGH,
        "accessibility",
        r"<div\b[^>]*\bonClick=",
        "A div handles click and is not a keyboard control.",
        "Use a button or a link, or add a key handler, role, and tabindex only when a native control cannot work.",
        "The control operates with Enter and Space and shows focus.",
        extensions=_UI,
    ),
    _rule(
        "missing-list-key",
        Severity.MEDIUM,
        "quality",
        r"\.map\(",
        "A list map was found. If it returns elements, they need a stable key.",
        "Key the element with the item's identity when the list is rendered.",
        "The rendered list warns no longer, and reordering does not reuse the wrong row.",
        confidence=Confidence.LOW,
        extensions=_UI,
    ),
    _rule(
        "outline-none",
        Severity.MEDIUM,
        "accessibility",
        r"outline\s*:\s*['\"]?none|outline:\s*none",
        "The focus outline is removed.",
        "Replace it with a visible focus style that meets contrast requirements.",
        "Keyboard focus is visible on the control at the viewports you captured.",
        extensions=_UI | frozenset({".css"}),
    ),
    # Emil Kowalski, emil-design-eng (https://github.com/emilkowalski/skills, MIT License).
    _rule(
        "transition-all",
        Severity.MEDIUM,
        "quality",
        r"transition(?:-property)?\s*:\s*all\b|transitionProperty\s*[:=]\s*['\"]all['\"]",
        "transition: all animates every property, including layout.",
        "Name the properties. Example: transition: transform 200ms var(--ease-out).",
        "The declaration lists transform and opacity, or the specific properties, and does not say all.",
        extensions=_UI,
    ),
    _rule(
        "scale-from-zero",
        Severity.MEDIUM,
        "quality",
        r"scale3d\(\s*0\s*,|scale\(\s*0(?:\.0+)?\s*[,)]",
        "An element animates from scale(0), which looks like it appears from nothing.",
        "Start from scale(0.95) or higher and opacity 0.",
        "The entering transform is at least scale(0.95) and fades opacity.",
        extensions=_UI,
    ),
    _rule(
        "ease-in-ui",
        Severity.MEDIUM,
        "quality",
        r"(?<![\w-])ease-in(?!-)|['\"]easeIn['\"]",
        "ease-in starts slow, so the UI feels sluggish at the moment the user is watching.",
        "Use a strong ease-out for enter and exit, or ease-in-out for movement already on screen.",
        "The timing function is ease-out, a custom ease-out curve, or ease-in-out.",
        extensions=_UI,
    ),
    _rule(
        "privileged-container",
        Severity.CRITICAL,
        "infrastructure",
        r"privileged\s*:\s*true",
        "The workload asks for privileged execution.",
        "Remove privileged and grant only the capabilities the process needs.",
        "The applied manifest does not set privileged.",
        extensions=frozenset({".yml", ".yaml"}),
    ),
    _rule(
        "latest-image",
        Severity.HIGH,
        "infrastructure",
        r"image\s*:\s*\S+:latest\b",
        "The image tag is latest, so the bits can change without a review.",
        "Pin a version or a digest.",
        "The manifest image field is a pinned reference.",
        extensions=frozenset({".yml", ".yaml"}),
    ),
    _rule(
        "run-as-root",
        Severity.HIGH,
        "infrastructure",
        r"runAsUser\s*:\s*0\b|USER\s+root\b",
        "The process is configured to run as root.",
        "Use a non-root user and a numeric runAsUser other than 0.",
        "The container user is not root.",
    ),
    _rule(
        "host-network",
        Severity.HIGH,
        "infrastructure",
        r"hostNetwork\s*:\s*true|hostPID\s*:\s*true",
        "The pod shares the host network or process namespace.",
        "Use the pod network unless this is a node agent with a written reason.",
        "The manifest no longer sets the host flag.",
        extensions=frozenset({".yml", ".yaml"}),
    ),
    _rule(
        "private-key",
        Severity.CRITICAL,
        "security",
        r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----",
        "A private key is present in the submitted text.",
        "Remove the key, rotate it, and load it from a secret store.",
        "The key block is gone from the file and from history that will be pushed.",
    ),
    _rule(
        "command-parameter",
        Severity.HIGH,
        "security",
        r"def\s+\w+\([^)]*\bcommand\s*:\s*str",
        "A function takes a free-form command string. In an MCP tool this is an unbounded execution capability.",
        "Accept a named operation and arguments, not a shell command.",
        "The tool schema has no field that is passed to a shell.",
        confidence=Confidence.MEDIUM,
        extensions=_PY,
    ),
)


def _extension(path: str) -> str:
    dot = path.rfind(".")
    if dot < 0 or "/" in path[dot:] or "\\" in path[dot:]:
        return ""
    return path[dot:].lower()


def _applies(rule: LineRule, path: str) -> bool:
    if rule.extensions is None:
        return True
    suffix = _extension(path)
    return suffix == "" or suffix in rule.extensions


def _finding(rule: LineRule, path: str, line_number: int, line: str, redactor: Redactor) -> Finding:
    excerpt = redactor.clean(line.strip())
    if len(excerpt) > _EXCERPT:
        excerpt = excerpt[: _EXCERPT - 3] + "..."
    identity = f"{rule.rule_id}|{path}|{line_number}|{excerpt}"
    digest = hashlib.sha256(identity.encode()).hexdigest()[:10]
    return Finding(
        id=f"F-{rule.rule_id}-{digest}",
        severity=rule.severity,
        category=rule.category,
        file=path,
        line=line_number,
        evidence=excerpt,
        explanation=rule.explanation,
        recommended_fix=rule.recommended_fix,
        verification=rule.verification,
        confidence=rule.confidence,
        limitations=_STANDARD_LIMIT,
        origin=(
            FindingOrigin.UNVERIFIED_SUSPICION
            if rule.confidence is Confidence.LOW
            else FindingOrigin.DETERMINISTIC
        ),
    )


def iter_source_lines(path: str, text: str) -> Iterable[tuple[str, int, str]]:
    """Yield path, new-file line number, and line text. Removed diff lines are skipped."""

    if (
        "\n+++" in f"\n{text}"
        or text.startswith("--- ")
        or text.startswith("+++ ")
        or text.startswith("diff ")
    ):
        yield from _iter_diff(text)
        return
    for number, line in enumerate(text.splitlines(), start=1):
        yield path, number, line


def _iter_diff(text: str) -> Iterable[tuple[str, int, str]]:
    current: str | None = None
    new_line: int | None = None
    for raw in text.splitlines():
        if raw.startswith("+++ "):
            name = raw[4:].split("\t", 1)[0]
            current = None if name == "/dev/null" else name.removeprefix("b/")
            continue
        if raw.startswith("@@"):
            match = re.search(r"\+(\d+)", raw)
            new_line = int(match.group(1)) if match else None
            continue
        if current is None or new_line is None:
            continue
        if raw.startswith("+") and not raw.startswith("+++"):
            yield current, new_line, raw[1:]
            new_line += 1
            continue
        if raw.startswith("-") and not raw.startswith("---"):
            continue
        if raw.startswith("\\"):
            continue
        yield current, new_line, raw[1:] if raw.startswith(" ") else raw
        new_line += 1


def _query_in_loop(path: str, text: str, redactor: Redactor) -> list[Finding]:
    suffix = _extension(path)
    if suffix and suffix not in _CODE:
        return []
    lines = text.splitlines()
    findings: list[Finding] = []
    loop = re.compile(r"^\s*(for|while)\b")
    query = re.compile(r"\.(execute|executemany|query|scalars)\s*\(")
    for index, line in enumerate(lines):
        if not loop.search(line):
            continue
        window = lines[index + 1 : index + 12]
        if any(query.search(item) for item in window):
            findings.append(
                _finding(
                    _rule(
                        "query-in-loop",
                        Severity.HIGH,
                        "performance",
                        r"$^",
                        "A query or command runs inside a loop.",
                        "Load the related rows in one query or an explicit batch, then measure the query count.",
                        "Capture the query count before and after on the same data.",
                        Confidence.MEDIUM,
                    ),
                    path,
                    index + 1,
                    line,
                    redactor,
                )
            )
    return findings


def _kubernetes_gaps(path: str, text: str, redactor: Redactor) -> list[Finding]:
    lowered = text.lower()
    if "kind:" not in lowered or "apiversion:" not in lowered:
        return []
    if not path.endswith((".yml", ".yaml")) and "deployment" not in lowered:
        return []
    findings: list[Finding] = []
    if "resources:" not in lowered:
        findings.append(
            _finding(
                _rule(
                    "k8s-missing-resources",
                    Severity.HIGH,
                    "infrastructure",
                    r"$^",
                    "The workload does not declare container resources.",
                    "Set CPU and memory requests and limits from a measured baseline.",
                    "The manifest contains resources.requests and resources.limits.",
                ),
                path,
                1,
                "kind: workload without resources",
                redactor,
            )
        )
    if "livenessprobe" not in lowered or "readinessprobe" not in lowered:
        findings.append(
            _finding(
                _rule(
                    "k8s-missing-probes",
                    Severity.HIGH,
                    "infrastructure",
                    r"$^",
                    "The workload is missing a liveness or readiness probe.",
                    "Add both probes against the real health endpoint.",
                    "The manifest contains livenessProbe and readinessProbe.",
                ),
                path,
                1,
                "kind: workload without probes",
                redactor,
            )
        )
    return findings


_MOTION_DECL = re.compile(
    r"transition(?:-duration)?\s*:|animation(?:-duration)?\s*:|@keyframes",
    re.IGNORECASE,
)
_DURATION_MS = re.compile(r"(?<![\d.])(\d+(?:\.\d+)?)ms\b", re.IGNORECASE)
_ORIGIN_CENTER = re.compile(
    r"transform-origin\s*:\s*center|transformOrigin\s*[:=]\s*['\"]center['\"]",
    re.IGNORECASE,
)
_POPOVER_NAME = re.compile(r"popover|tooltip|dropdown|\bmenu\b|\bselect\b", re.IGNORECASE)
_MODAL_NAME = re.compile(r"\bmodal\b|\bdialog\b", re.IGNORECASE)
_MOTION_EXEMPT = re.compile(r"\b(?:modals?|drawers?|sheets?|toasts?)\b", re.IGNORECASE)
_HOVER_PSEUDO = re.compile(r":hover\b")
_HOVER_MEDIA = re.compile(r"hover\s*:\s*hover", re.IGNORECASE)


def _ui_motion_path(path: str) -> bool:
    suffix = _extension(path)
    return suffix == "" or suffix in _UI


def _ui_motion_gaps(path: str, text: str, redactor: Redactor) -> list[Finding]:
    """File-level design-engineering checks that a single line cannot decide.

    Patterns follow Emil Kowalski's emil-design-eng skill
    (https://github.com/emilkowalski/skills, MIT License).
    """

    if not _ui_motion_path(path):
        return []
    lines = text.splitlines()
    findings: list[Finding] = []
    motion_lines = [index for index, line in enumerate(lines) if _MOTION_DECL.search(line)]
    if motion_lines and "prefers-reduced-motion" not in text.casefold():
        line_number = motion_lines[0] + 1
        findings.append(
            _finding(
                _rule(
                    "reduced-motion",
                    Severity.MEDIUM,
                    "accessibility",
                    r"$^",
                    "The file animates and does not mention prefers-reduced-motion.",
                    "Remove movement under prefers-reduced-motion. Keep opacity and color that aid comprehension.",
                    "With prefers-reduced-motion enabled, the changed element no longer moves.",
                    Confidence.LOW,
                ),
                path,
                line_number,
                lines[motion_lines[0]],
                redactor,
            )
        )
    if not _HOVER_MEDIA.search(text):
        for index, line in enumerate(lines):
            if not _HOVER_PSEUDO.search(line):
                continue
            window = "\n".join(lines[max(0, index - 2) : index + 6])
            if not re.search(r"transform|animation|transition", window, re.IGNORECASE):
                continue
            findings.append(
                _finding(
                    _rule(
                        "hover-not-gated",
                        Severity.MEDIUM,
                        "quality",
                        r"$^",
                        "A :hover rule is not gated to devices that can actually hover.",
                        "Wrap the hover motion in @media (hover: hover) and (pointer: fine).",
                        "The hover effect does not run on a touch-only viewport.",
                        Confidence.MEDIUM,
                    ),
                    path,
                    index + 1,
                    line,
                    redactor,
                )
            )
            break
    for index, line in enumerate(lines):
        if _ORIGIN_CENTER.search(line):
            window = "\n".join(lines[max(0, index - 5) : index + 3])
            if _POPOVER_NAME.search(window) and not _MODAL_NAME.search(window):
                findings.append(
                    _finding(
                        _rule(
                            "popover-origin-center",
                            Severity.MEDIUM,
                            "quality",
                            r"$^",
                            "A popover, tooltip, dropdown, or menu scales from the center.",
                            "Set transform-origin from the trigger, or use var(--transform-origin). Modals stay centered.",
                            "The surface scales from the control that opened it.",
                        ),
                        path,
                        index + 1,
                        line,
                        redactor,
                    )
                )
        if not _MOTION_DECL.search(line):
            continue
        duration = _DURATION_MS.search(line)
        if duration is None:
            continue
        milliseconds = float(duration.group(1))
        window = "\n".join(lines[max(0, index - 4) : index + 1])
        exempt = _MOTION_EXEMPT.search(window) is not None
        if milliseconds > 500 or (milliseconds > 300 and not exempt):
            findings.append(
                _finding(
                    _rule(
                        "ui-motion-duration",
                        Severity.LOW,
                        "quality",
                        r"$^",
                        "The transition is longer than ordinary UI motion. Modals, drawers, sheets, and toasts are the exceptions.",
                        "Use 150-250ms for UI. Modals, drawers, and sheets stay within 500ms. Toasts may use about 400ms.",
                        "The duration matches the surface. A deliberate hold, such as hold-to-delete, can stay slow.",
                        Confidence.LOW,
                    ),
                    path,
                    index + 1,
                    line,
                    redactor,
                )
            )
    return findings


def review_sources(
    sources: list[tuple[str, str]],
    redactor: Redactor,
    *,
    categories: frozenset[str] | None = None,
) -> tuple[list[Finding], bool]:
    """Return deterministic findings and whether the list was truncated."""

    found: list[Finding] = []
    seen: set[str] = set()
    for path, text in sources:
        for rule in LINE_RULES:
            if categories is not None and rule.category not in categories:
                continue
            if not _applies(rule, path):
                continue
            for file_path, line_number, line in iter_source_lines(path, text):
                if rule.rule_id == "missing-list-key" and "key=" in line:
                    continue
                if rule.pattern.search(line):
                    item = _finding(rule, file_path, line_number, line, redactor)
                    if item.id not in seen:
                        seen.add(item.id)
                        found.append(item)
        if categories is None or "performance" in categories:
            for item in _query_in_loop(path, text, redactor):
                if item.id not in seen:
                    seen.add(item.id)
                    found.append(item)
        if categories is None or "infrastructure" in categories:
            for item in _kubernetes_gaps(path, text, redactor):
                if item.id not in seen:
                    seen.add(item.id)
                    found.append(item)
        if categories is None or categories & {"quality", "accessibility"}:
            for item in _ui_motion_gaps(path, text, redactor):
                if categories is not None and item.category not in categories:
                    continue
                if item.id not in seen:
                    seen.add(item.id)
                    found.append(item)
    found.sort(key=lambda item: (SEVERITY_RANK[item.severity], item.id))
    truncated = len(found) > _MAX_FINDINGS
    return found[:_MAX_FINDINGS], truncated
