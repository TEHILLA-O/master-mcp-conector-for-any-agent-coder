"""Language and backend-framework policies."""

from engineering_guardian.policies.model import Policy

POLICIES: tuple[Policy, ...] = (
    Policy(
        id="backend.python",
        family="backend",
        summary="Python changes stay typed, deterministic, and explicit about failures.",
        applies_when="Python code is in the change.",
        languages=["python"],
        mandatory=[
            "Type public functions and data structures. Run a type checker on the package.",
            "Do not use bare except, eval, exec, pickle on untrusted bytes, or yaml.load without SafeLoader.",
            "Keep dependency installation in the project lockfile.",
            "Tests use the real function or a real local service for the behavior being claimed.",
            "Read secrets from the environment at startup and fail if a required one is missing.",
        ],
        recommended=[
            "Format and lint with one configured tool so review comments are not about style.",
            "Prefer pathlib and explicit encodings when reading text.",
        ],
        anti_patterns=[
            "A mutable default argument.",
            "except Exception: pass",
            "A test that monkeypatches the function under test and then asserts the patch.",
        ],
        verification=[
            "pytest for the changed behavior, plus the configured type checker and linter."
        ],
        evidence=["pytest, mypy or pyright, and ruff (or the project's equivalents)."],
        references=["PEP 8", "The project pyproject.toml"],
    ),
    Policy(
        id="backend.fastapi",
        family="backend",
        summary="FastAPI handlers validate bodies, depend on explicit auth, and limit what they touch.",
        applies_when="FastAPI or an equivalent Starlette API.",
        frameworks=["fastapi"],
        mandatory=[
            "Declare request and response models. Do not accept an untyped dict for a JSON body.",
            "Put authentication in a dependency or middleware that runs before the handler body.",
            "Do not build SQL or shell strings from path or query parameters.",
            "Configure a request-size limit and timeouts on outbound HTTP clients.",
            "Exception handlers return a stable JSON error and do not leak the traceback.",
        ],
        recommended=[
            "Use dependency overrides in tests rather than a global flag that disables auth.",
            "Share one HTTP client with a timeout instead of constructing a client per call.",
        ],
        anti_patterns=[
            "A path operation that interpolates a query parameter into SQL.",
            "CORS allow_origins=['*'] on an API that uses cookies or authorization headers.",
        ],
        verification=[
            "httpx or Starlette tests for the success path, a 422 invalid body, and a 401 missing credential.",
        ],
        evidence=["Those three tests and the model used by the route."],
        references=["FastAPI documentation on dependencies, security, and response models."],
    ),
    Policy(
        id="backend.typescript",
        family="backend",
        summary="TypeScript boundaries are typed and runtime-validated where data enters.",
        applies_when="TypeScript application or service code.",
        languages=["typescript"],
        mandatory=[
            "Keep strict compiler options on for the package being changed.",
            "Validate external input at runtime. A TypeScript type does not check a JSON body.",
            "Do not silence the compiler with a blanket any or a ts-ignore for the changed code.",
            "Await or explicitly handle promises that represent the operation's result.",
        ],
        recommended=[
            "Share types between an API client and server only when they are generated from one schema.",
        ],
        anti_patterns=[
            "as any to get past a failing check.",
            "A non-null assertion on a value that came from the network.",
        ],
        verification=["tsc --noEmit and the project test command."],
        evidence=["Compiler output and test output."],
        references=["TypeScript handbook, strictness."],
    ),
    Policy(
        id="backend.javascript",
        family="backend",
        summary="JavaScript changes avoid dynamic execution and validate data at the boundary.",
        applies_when="JavaScript without a TypeScript compiler gate.",
        languages=["javascript"],
        mandatory=[
            "Do not use eval or the Function constructor on data you did not write in source.",
            "Validate request bodies with a schema library or explicit checks before use.",
            "Lint the changed files with the project configuration.",
            "Do not claim a type-checker gate for files the compiler does not see.",
        ],
        recommended=[
            "Add types at the module boundary when the surrounding code is already typed.",
        ],
        anti_patterns=[
            "Implicit globals and unused disable comments that hide the changed line.",
        ],
        verification=[
            "The project linter and unit tests. Type checking is not a required gate unless the files are type-checked."
        ],
        evidence=["Lint and test output."],
        references=["The project ESLint configuration."],
    ),
)
