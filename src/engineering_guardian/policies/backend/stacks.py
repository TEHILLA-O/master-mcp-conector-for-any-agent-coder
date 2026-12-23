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
    Policy(
        id="backend.infinite-resize-loop-protection",
        family="backend",
        summary="An image derivative cannot retrigger the processor that created it.",
        applies_when="API, service, and web apps that resize or transform media, including serverless functions.",
        application_types=["api", "service", "web"],
        deployments=["serverless", "cloud"],
        selector_mode="any",
        mandatory=[
            "Cap the number of resize or transform iterations for one source image.",
            "Make a derivative idempotent. Use a deterministic output key such as a content hash plus the size, skip the work when that object already exists, and write derivatives to a prefix or bucket that does not trigger the processor.",
            "Tag a derivative with source id, generation, or depth, and refuse to process an object already marked as a derivative.",
            "Count repeated operations on the same file or content hash in a window, using a shared counter, and stop after the threshold.",
            "Put a failed job on a dead-letter queue, set a per-job timeout, and alert when storage grows without a matching request. Log the file hash, iteration count, trigger source, and action.",
        ],
        recommended=["Ignore the processor's own write events by identity, not only by filename."],
        anti_patterns=[
            "Writing the resized object back into the bucket prefix that invokes the function.",
            "A counter kept in the function instance.",
        ],
        verification=[
            "A test that a re-triggered derivative is skipped and that the loop stops at the iteration cap.",
        ],
        evidence=[
            "The iteration cap, the test, the trigger and prefix configuration, and a log sample."
        ],
        references=[
            "CWE-835 Loop with Unreachable Exit Condition",
            "CWE-674 Uncontrolled Recursion",
            "Cloud provider guidance on recursive invocation, including AWS Lambda recursive loop detection",
        ],
    ),
    Policy(
        id="backend.queue-backpressure",
        family="backend",
        summary="A queue has a maximum depth, and producers stop or shed when consumers fall behind.",
        applies_when="Services that enqueue work for a worker.",
        application_types=["api", "service", "web"],
        mandatory=[
            "Detect a producer that enqueues without reading the queue depth.",
            "Set a maximum depth and a maximum message age. Expose both.",
            "When the depth is at the cap, reject or shed new work. Do not grow the queue without a bound and do not retry a poison message forever.",
            "Log the queue name, depth, age, and action. Alert when depth or age crosses the threshold.",
        ],
        recommended=["Move a message that fails past its attempt cap to a dead-letter queue."],
        anti_patterns=[
            "A worker outage that leaves the producer accepting every request into an unbounded queue."
        ],
        verification=[
            "A test or a drill where the consumer is stopped and the producer rejects once the depth cap is reached."
        ],
        evidence=["The depth cap, the test or drill note, and an alert rule."],
        references=[
            "CWE-770 Allocation of Resources Without Limits or Throttling",
            "CWE-400 Uncontrolled Resource Consumption",
        ],
    ),
    Policy(
        id="backend.circular-trigger-protection",
        family="backend",
        summary="A database or event write cannot retrigger the function that wrote it.",
        applies_when="Services and serverless functions whose write can fire the same trigger.",
        application_types=["api", "service"],
        deployments=["serverless", "cloud"],
        selector_mode="any",
        mandatory=[
            "Detect a function that writes to the same table, bucket, or topic that invoked it. Image-derivative loops stay under backend.infinite-resize-loop-protection.",
            "No self triggering functions: a handler must not write or publish in a way that fires itself again, for example a save handler that updates the same row and runs again on that update. Each run costs invocations and database reads, and a budget alert does not stop the loop.",
            "Cap how many times one source event may be reprocessed. Carry a depth or causation id on the event.",
            "Stop when the event is already a consequence of this function, or when the depth cap is hit. Send the leftover to a dead-letter path.",
            "Log the causation id, depth, trigger, and action. Alert when the dead-letter path receives a loop.",
        ],
        recommended=[
            "Split the trigger prefix or table from the output the function writes.",
            "Related: infrastructure.spend-caps-and-rate-limits covers hard spend caps, because a budget alert only reports the bill.",
        ],
        anti_patterns=[
            "A row update that fires the trigger that updates the row again.",
            "A topic subscriber that publishes back to the same topic.",
        ],
        verification=[
            "A test event that the function would re-emit is not processed a second time, and a third hop stops at the cap."
        ],
        evidence=["The depth cap, the trigger configuration, the test, and a log sample."],
        references=[
            "CWE-835 Loop with Unreachable Exit Condition",
            "Cloud recursive-invocation guidance",
            "Strengthened with the no self triggering functions rule from: Source: Instagram reel by Omer | AI & Startups (@omerkhaaan), 14 December 2026, https://www.instagram.com/reel/Dg75BdYoAUQ/. The reel's closing checklist: spend caps and rate limits, keyboard and alt text, row level security on every table, consent before texting, and no self triggering functions. Figures and claims in the reel are the creator's and are not verified here.",
        ],
    ),
    Policy(
        id="backend.unbounded-state-growth",
        family="backend",
        summary="In-memory history, caches, and global lists have a maximum size and an eviction rule.",
        applies_when="Services that accumulate conversation, cache, or request state in process memory.",
        application_types=["api", "service", "agent", "mcp"],
        mandatory=[
            "Detect a list, dict, or cache that grows with each request, message, or session and has no eviction.",
            "Cap the number of entries and the bytes. Evict or summarise the oldest entries.",
            "Refuse to append once the cap is hit, or drop the oldest, on purpose. Do not keep the whole history for the life of the process.",
            "Log the structure name, the size, and the eviction. Alert when a process approaches its memory limit because of that structure.",
        ],
        recommended=[
            "Store durable history in a store with its own retention, and keep only a window in memory."
        ],
        anti_patterns=[
            "A global list of every request.",
            "A conversation appended to the prompt with no window.",
        ],
        verification=[
            "A test that fills the structure past the cap and asserts the size stays at the cap."
        ],
        evidence=["The cap, the eviction rule, and the test."],
        references=["CWE-401 Missing Release of Memory after Effective Lifetime", "CWE-770"],
    ),
    Policy(
        id="backend.crawl-loop-protection",
        family="backend",
        summary="A client or a crawler that follows a next link stops at a page cap and a seen-set.",
        applies_when="Jobs or clients that follow pagination or links, including scrapers and API walkers.",
        application_types=["api", "service", "cli"],
        mandatory=[
            "Detect a loop that requests the next page or the next URL from the previous response.",
            "Cap the page count and the total bytes. Remember the URLs or cursors already seen.",
            "Stop when the cap is hit, the cursor repeats, or a next link points at a visited URL. Do not follow a host that is off the allowlist.",
            "Log the start URL, the page count, and the stop reason. Alert when a job dies at the cap on a schedule.",
        ],
        recommended=[
            "Persist the cursor so a retry continues instead of starting at the first page."
        ],
        anti_patterns=[
            "A while next: fetch(next) with no page cap and no seen-set.",
            "Following every link on a page, including off-site links.",
        ],
        verification=[
            "A fixture that repeats the same next cursor stops, and a fixture longer than the cap stops at the cap."
        ],
        evidence=["The page cap, the tests, and a log sample with the stop reason."],
        references=[
            "CWE-835 Loop with Unreachable Exit Condition",
            "CWE-400 Uncontrolled Resource Consumption",
        ],
    ),
    Policy(
        id="backend.scheduled-job-overlap",
        family="backend",
        summary="A scheduled job takes a lock so a second start does not overlap the first.",
        applies_when="Cron, scheduled functions, and workers that run on a timer.",
        application_types=["api", "service"],
        deployments=["serverless", "cloud", "kubernetes"],
        selector_mode="any",
        mandatory=[
            "Detect a schedule that can fire again before the previous run finishes.",
            "Take a shared lock or a lease with a timeout longer than a healthy run and shorter than a stuck one.",
            "Skip or queue the overlapping start. Do not run two writers of the same job. Release the lock on success and on failure.",
            "Log the job name, the lock holder, and whether the start was skipped. Alert when a run exceeds its lease.",
        ],
        recommended=[
            "Make the job idempotent so a lease expiry retry does not double-apply a side effect."
        ],
        anti_patterns=[
            "A cron with no lock on a job that charges or emails.",
            "A lock stored in the process that a second instance cannot see.",
        ],
        verification=[
            "A test where a second start while the first holds the lock does not run the body."
        ],
        evidence=["The lock configuration, the test, and a log sample."],
        references=[
            "CWE-362 Concurrent Execution using Shared Resource with Improper Synchronization"
        ],
    ),
    Policy(
        id="backend.log-flood-protection",
        family="backend",
        summary="A hot path cannot write an unbounded number of log events.",
        applies_when="Services that log per request, per message, or per retry.",
        application_types=["api", "service", "web", "mcp"],
        mandatory=[
            "Detect a log statement inside a loop or on a path an attacker can call.",
            "Cap the rate of identical events. Sample or aggregate past the cap. Cap the size of one event.",
            "Drop or sample further events at the cap. Do not log a body, a token, or a personal record to make the line useful.",
            "Log a single summary with the drop count. Alert when the drop rate or the log volume spikes.",
        ],
        recommended=["Keep a metric for the hot event and a log for the state change."],
        anti_patterns=[
            "Logging the full request body on every call.",
            "A retry loop that logs the payload at every attempt with no cap.",
        ],
        verification=[
            "A test or a bench that emits more than the cap and asserts the sink received the summary, not one line per event."
        ],
        evidence=["The rate cap and the test or bench note."],
        references=[
            "CWE-779 Logging of Excessive Data",
            "CWE-400 Uncontrolled Resource Consumption",
        ],
    ),
    Policy(
        id="backend.rag-reindex-loop-protection",
        family="backend",
        summary="An index write cannot enqueue another full reindex of the same corpus.",
        applies_when="RAG, chat, and search apps that embed or reindex documents.",
        application_types=["rag", "chat", "api", "service"],
        mandatory=[
            "Detect a pipeline where an embedding write, a document update, or a retrieval cache fill enqueues the same indexing job.",
            "Cap reindex frequency per document and per corpus. Skip a document whose content hash is already indexed at the target generation.",
            "Stop when the generation does not change or the cap is hit. Do not enqueue the corpus because one chunk was written.",
            "Log the corpus id, the generation, the document hash, and the action. Alert when reindex jobs repeat for one corpus.",
        ],
        recommended=["Separate the index bucket or table from the trigger that starts indexing."],
        anti_patterns=[
            "A storage event on the embedding output that starts the embedding job again."
        ],
        verification=[
            "A test that writing an embedding does not enqueue another reindex, and that a second request for the same hash is skipped."
        ],
        evidence=["The frequency cap, the trigger configuration, the test, and a log sample."],
        references=[
            "CWE-835 Loop with Unreachable Exit Condition",
            "OWASP LLM Top 10 LLM10 Unbounded Consumption",
        ],
    ),
    Policy(
        id="backend.export-generation-limit",
        family="backend",
        summary="An export or a generated file has a row cap, a byte cap, and a lifetime.",
        applies_when="APIs and services that generate a download, a report, or a dump.",
        application_types=["api", "service", "web"],
        mandatory=[
            "Detect an export that reads a table or a list into a file.",
            "Cap rows, bytes, and how many exports one actor may start per window. Paginate the read.",
            "Abort the export at the cap and delete a partial file that will not be delivered. Do not hold the result forever.",
            "Log the actor hash, the row count, the bytes, and the action. Alert when exports pile up or a single export hits the cap.",
        ],
        recommended=["Expire the object and require a new authorized request to regenerate it."],
        anti_patterns=[
            "SELECT of the whole table into a spreadsheet on every click.",
            "A temporary file that is never removed.",
        ],
        verification=[
            "A test that an export over the row cap aborts and does not leave a complete public object."
        ],
        evidence=["The caps, the test, and a log sample."],
        references=[
            "CWE-770 Allocation of Resources Without Limits or Throttling",
            "OWASP API Security Top 10 API4:2023",
        ],
    ),
    Policy(
        id="backend.native-memory-safety",
        family="backend",
        summary="Native code checks bounds, lifetimes, and integer ranges before it reads or writes memory.",
        applies_when="C, C++, Rust unsafe, or another native extension is part of the change.",
        languages=["c", "cpp", "rust"],
        mandatory=[
            "Detect a buffer write, a pointer dereference, an unchecked cast, or an arithmetic step that sizes an allocation.",
            "Cap the copy length to the destination size. Check a pointer or a span before use. Reject a length that overflows the size calculation.",
            "Fail the operation on a failed check. Do not allocate from an untrusted length that wrapped.",
            "Log the function and the failed check in a crash or a test report. Alert when a sanitizer build goes red.",
        ],
        recommended=["Run an address and undefined-behavior sanitizer on the native tests."],
        anti_patterns=[
            "memcpy with a length from the caller.",
            "A nullable pointer dereferenced with no check.",
            "size_t arithmetic that wraps before malloc.",
        ],
        verification=[
            "A sanitizer run, or a unit test, that a too-long input and a null pointer are rejected."
        ],
        evidence=["The sanitizer or test output and the check site."],
        references=[
            "CWE-787 Out-of-bounds Write",
            "CWE-125 Out-of-bounds Read",
            "CWE-416 Use After Free",
            "CWE-119 Improper Restriction of Operations within the Bounds of a Memory Buffer",
            "CWE-190 Integer Overflow or Wraparound",
            "CWE-476 NULL Pointer Dereference",
        ],
    ),
    Policy(
        id="backend.race-and-toctou",
        family="backend",
        summary="A check and the action that depends on it happen as one authorized step. Warning if not followed for production apps.",
        applies_when="Services that check a balance, a quota, a file, or a role and then act.",
        application_types=["api", "service", "web"],
        mandatory=[
            "Warning if not followed for production apps: a check and a dependent write that are not one atomic step on balances, stock, coupons, or quotas fails the production readiness review.",
            "Detect a read of a quota, a balance, an object owner, or a file, followed by a later write that assumes the read is still true.",
            "Make the check and the mutation one transaction, one compare-and-swap, or one lock with a defined owner.",
            "On conflict, abort and retry a bounded number of times or return a conflict to the caller. Do not apply the write after the predicate has changed.",
            "Log the conflict and the retry count. Alert when conflicts dominate a route.",
        ],
        recommended=[
            "Use a unique constraint for an idempotency key so two requests cannot both insert the win.",
            "Secure coding pattern: UPDATE accounts SET balance = balance - :amount WHERE id = :id AND balance >= :amount, then check the affected row count. Or use SELECT ... FOR UPDATE inside a transaction.",
            "Related: security.client-trusted-pricing covers server side prices, and security.sensitive-business-flow covers automated abuse of purchase flows.",
        ],
        anti_patterns=[
            "if balance > price: charge(), with no transaction.",
            "Checking a file path and later opening it after a rename.",
        ],
        verification=["A test with two concurrent callers where only one mutation commits."],
        evidence=["The transaction or compare-and-swap site and the concurrency test."],
        references=["CWE-362 Race Condition", "CWE-367 Time-of-check Time-of-use"],
    ),
)
