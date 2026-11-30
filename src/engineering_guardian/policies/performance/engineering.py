"""Performance policies. Targets are goals, not fabricated measurements."""

from engineering_guardian.policies.model import Policy

POLICIES: tuple[Policy, ...] = (
    Policy(
        id="performance.backend",
        family="performance",
        summary="Change the backend hot path only after a measurement names the bottleneck.",
        applies_when="Python API, service, or web backend work.",
        application_types=["api", "service", "web"],
        languages=["python"],
        mandatory=[
            "Name the metric (latency, query count, memory, or throughput) before changing an algorithm or query.",
            "Record a baseline in conditions you can repeat.",
            "Do not fetch a collection and then query once per row. Load the relation in one query or an explicit batch.",
            "Paginate unbounded lists and select the columns the caller uses.",
            "Close or return connections, files, and clients on every path, including errors.",
            "Keep CPU-heavy work off the event loop or behind an explicit concurrency limit.",
        ],
        recommended=[
            "Add the index that matches the new predicate, and include the query plan in the evidence when the database is the bottleneck.",
            "Cache only after the measurement shows repeated identical work, and define how the cache is invalidated.",
        ],
        anti_patterns=[
            "SELECT * from a hot endpoint.",
            "A query inside a loop over the result of another query.",
            "A claimed speedup with no before and after numbers.",
        ],
        verification=[
            "Repeat the baseline measurement after the change. Report p50 and p95 when latency is the target.",
        ],
        evidence=["Metric name, baseline, after value, environment, and sample size or duration."],
        references=["The service's own latency budget, if one is documented."],
    ),
    Policy(
        id="performance.api",
        family="performance",
        summary="API latency and payload size are requirements, not impressions.",
        applies_when="Request/response services.",
        application_types=["api", "service", "mcp"],
        mandatory=[
            "Set a timeout on every outbound request and on database statements that can wait on a lock.",
            "Bound response payload size. Do not return an entire table to a UI list.",
            "Retries use backoff and apply to idempotent calls only.",
            "A rate limit returns a clear rejection rather than queuing without bound.",
        ],
        recommended=[
            "Publish the budget you are aiming at (p50, p95, p99, error rate) from the product requirement, not from a generic number.",
        ],
        anti_patterns=[
            "Retrying a failed POST until it succeeds.",
            "Logging the full response body on the hot path.",
        ],
        verification=["A timed run against a local or staging build, with concurrency stated."],
        evidence=[
            "Latency distribution or a single-request timing with the environment named. Not a guessed number."
        ],
        references=["The API's product requirement for response time."],
    ),
    Policy(
        id="performance.frontend",
        family="performance",
        summary="Frontend performance is judged with field metrics, not with a compile.",
        applies_when="Web and React UI.",
        application_types=["web", "frontend"],
        frameworks=["react"],
        selector_mode="any",
        mandatory=[
            "Treat LCP <= 2.5s, INP <= 200ms, and CLS <= 0.1 as field goals. Do not report them as local results unless a tool measured them.",
            "Do not add a client dependency or a large asset without a reason tied to the UI.",
            "Code-split routes that a user does not need on first paint.",
            "Virtualize a list only when the rendered size is large enough to show up in a profile.",
            "Reserve space for images and async content so layout does not jump.",
        ],
        recommended=[
            "Measure a production-like build. Development mode timings are not a baseline.",
            "Animate transform and opacity. Width, height, margin, and padding force layout and paint.",
        ],
        anti_patterns=[
            "A new library for a single simple widget.",
            "An optimization applied with no before and after trace.",
            "A transition of width, height, margin, or padding on a control that can move with transform.",
        ],
        verification=[
            "A Lighthouse or Web Vitals trace, or a browser performance recording, on the changed view.",
        ],
        evidence=[
            "The trace, the URL or route, the viewport, and the metric values it actually printed."
        ],
        references=["https://web.dev/articles/vitals"],
    ),
    Policy(
        id="performance.homepage-post-pagination",
        family="performance",
        summary="A homepage, feed, or list loads a bounded first page, not the full history.",
        applies_when="Web and frontend apps, and APIs that serve lists.",
        application_types=["web", "frontend", "api"],
        mandatory=[
            "Never load the full post or item history on first render of a homepage, feed, or list.",
            "Cap the initial load with a server-side limit. A sensible default is 10 to 20 items, with a hard maximum enforced in the API and the query, not only in the UI.",
            "Use cursor or keyset pagination, preferred over offset on large tables. Load more or infinite scroll through an IntersectionObserver.",
            "Lazy-load images and media below the fold, keep the payload size bounded, and index the sort column.",
            "Do not issue an N+1 query per post.",
        ],
        recommended=[
            "Return a next cursor and omit it when the page is the last one.",
            "Select only the columns the card needs.",
        ],
        anti_patterns=[
            "SELECT of every post, with the client hiding all but the first screen.",
            "Offset pagination that scans further on every page of a large table.",
            "An image tag for every historical attachment on first paint.",
        ],
        verification=[
            "A test that the first page returns at most N items and a next cursor.",
            "An LCP or payload measurement before and after the cap.",
        ],
        evidence=[
            "The API limit in code, the query plan or index, the first-page test, and the before and after measurement."
        ],
        references=[
            "OWASP API Security Top 10 API4:2023 Unrestricted Resource Consumption",
            "CWE-770 Allocation of Resources Without Limits or Throttling",
        ],
    ),
)
