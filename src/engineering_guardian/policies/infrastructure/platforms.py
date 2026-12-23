"""Docker, Kubernetes, and PostgreSQL policies."""

from engineering_guardian.policies.model import Policy

POLICIES: tuple[Policy, ...] = (
    Policy(
        id="infrastructure.docker",
        family="infrastructure",
        summary="Images are reproducible, small enough to review, and do not run as root.",
        applies_when="A Dockerfile, container deployment, or Railway deploy is in scope.",
        frameworks=["docker"],
        deployments=["docker", "railway"],
        selector_mode="any",
        mandatory=[
            "Pin the base image. Do not ship a latest tag.",
            "Run as a non-root user.",
            "Copy only what the process needs. Exclude .env, .git, and local virtual environments.",
            "Do not pass secrets as build arguments that remain in image history.",
            "Listen on the platform port and on 0.0.0.0 only inside the container network.",
        ],
        recommended=[
            "Use a health check that does not require a secret to answer.",
            "Keep build tools out of the final stage.",
        ],
        anti_patterns=[
            "USER root in the final stage for convenience.",
            "COPY . . with no dockerignore.",
        ],
        verification=["Image config shows the user, the tag or digest, and the exposed port."],
        evidence=["Dockerfile review and, when built, the image user and entrypoint."],
        references=["OWASP Cheat Sheet: Docker Security", "https://docs.railway.com/"],
    ),
    Policy(
        id="infrastructure.kubernetes",
        family="infrastructure",
        summary="Workloads declare resources, probes, and a non-privileged security context.",
        applies_when="Kubernetes manifests or Helm charts are in scope.",
        frameworks=["kubernetes"],
        deployments=["kubernetes"],
        selector_mode="any",
        mandatory=[
            "Set CPU and memory requests and limits on every application container.",
            "Set a readiness probe and a liveness probe that check the process, not only that the port opened.",
            "Do not set privileged, hostNetwork, or hostPID unless the workload is a node agent and the reason is documented.",
            "Run as a non-root user and drop unused capabilities.",
            "Do not mount the service account token into a pod that does not call the API.",
        ],
        recommended=[
            "Use a read-only root filesystem when the process can write to an emptyDir or a volume instead.",
            "Pin the image by digest in production.",
        ],
        anti_patterns=[
            "image: app:latest",
            "A Deployment with no resources block and no probes.",
        ],
        verification=["Manifest review and a dry-run apply or a schema check."],
        evidence=["The manifest fields above, quoted from the file that will be applied."],
        references=["Kubernetes documentation on resource management and pod security."],
    ),
    Policy(
        id="infrastructure.postgresql",
        family="infrastructure",
        summary="PostgreSQL access is parameterized, indexed for the real predicates, and least-privilege.",
        applies_when="PostgreSQL is part of the stack.",
        frameworks=["postgresql"],
        mandatory=[
            "Pass query values as parameters.",
            "Add an index for a new predicate that will run on a large table, and show why that index matches the query.",
            "The application role cannot create roles, drop schemas, or read other databases.",
            "A migration that rewrites a large table has a lock and rollout note.",
        ],
        recommended=[
            "EXPLAIN the new query on a representative data set before calling it an improvement.",
        ],
        anti_patterns=[
            "A sequential scan accepted as the design for a hot endpoint without a measurement.",
            "One connection per request with no pool and no timeout.",
        ],
        verification=["Query text, parameters, and EXPLAIN output when performance is the task."],
        evidence=["The SQL, the role, and the plan or the reason a plan was not captured."],
        references=["PostgreSQL documentation on PREPARE and indexes."],
    ),
    Policy(
        id="infrastructure.autoscaling-cost-cap",
        family="infrastructure",
        summary="Autoscaling has a ceiling so a traffic or bug spike cannot grow the bill without a stop.",
        applies_when="Hosted, Kubernetes, or cloud workloads that scale out.",
        deployments=["kubernetes", "cloud", "railway"],
        application_types=["api", "service", "web"],
        selector_mode="any",
        mandatory=[
            "Detect replica, instance, or concurrency growth against a baseline.",
            "Set a maximum replica or instance count and a budget alarm. The cap is configuration, not a dashboard hope.",
            "When the cap is hit, stop scaling out. Shed or queue work with a bound instead of raising the cap automatically.",
            "Log the metric, the cap, the current size, and the action. Alert on the budget and on unexpected scale-out.",
        ],
        recommended=[
            "Scale on a signal that saturates, and require a cooldown before another step.",
        ],
        anti_patterns=[
            "An autoscaler with no maximum and no spend alarm.",
            "A liveness probe that restarts a crash loop into more replicas.",
        ],
        verification=[
            "The max replica or concurrency field, and an alarm that fires in a drill or a fixture."
        ],
        evidence=[
            "The cap configuration, the alarm rule, and a log or event sample from a scale event."
        ],
        references=[
            "CWE-400 Uncontrolled Resource Consumption",
            "Cloud provider guidance on autoscaler maximums and budget alerts",
        ],
    ),
    Policy(
        id="infrastructure.public-object-storage",
        family="infrastructure",
        summary="Object storage is private unless a bucket is an intentional public asset.",
        applies_when="Apps that store files, images, exports, or backups in object storage.",
        application_types=["api", "service", "web"],
        deployments=["cloud"],
        selector_mode="any",
        mandatory=[
            "Detect public ACLs, public policies, and objects readable without authentication.",
            "Block public access at the account or bucket by default. A public exception names the prefix and the reason.",
            "Refuse a deploy that opens a bucket of private or user data. Remove the public grant rather than documenting it as temporary.",
            "Log the bucket, the principal hash, and the action. Alert when a private bucket becomes public.",
            "A bucket of user uploads is not public, and there is no download all or listing action for uploads that does not check the caller owns them or is allowed to see them.",
            "Private user uploads and storage buckets are not configured with public-read or anonymous listing access.",
        ],
        recommended=[
            "Serve private objects through a short-lived signed URL.",
            "Log out and request a private object URL from a signed-out session. The request fails.",
            "Related: UK GDPR, GDPR, and CCPA or CPRA treat an anonymously readable user-upload bucket as a disclosure of personal data. Pair with security.supabase-storage-policies. This is an engineering check, not a legal conclusion.",
        ],
        anti_patterns=[
            "A bucket policy with Principal * on user uploads.",
            "A backup bucket left public so a script can wget it.",
            "A user uploads bucket marked public with a download all button for every file users uploaded.",
            "A private user-upload bucket with public-read or anonymous listing left on.",
        ],
        verification=[
            "A policy or ACL check that fails when a private bucket allows anonymous read."
        ],
        evidence=[
            "The block-public-access setting and the check output, with object keys redacted."
        ],
        references=[
            "OWASP ASVS V8 Data Protection",
            "CWE-732 Incorrect Permission Assignment for Critical Resource",
            "Related: security.supabase-storage-policies is the Supabase specific storage check.",
            "Strengthened with the user uploads bucket rule from: Source: Instagram reel by Ryan Naghibzadeh - App Marketing & Growth (@ryannaghib), 24 November 2026, https://www.instagram.com/reel/DgHE7O6Omft/. The reel, titled What a hacker tries next on your vibe coded app, Part 2, lists thirteen checks: random email at login, type /api/users, flip premium to true, refund and keep premium, reset link to my email, stay logged in, ask your AI for uploads, read deleted messages, home address in photos, fake emails from you, copy your whole code, database password in error, and download every photo. Figures and claims in the reel are the creator's and are not verified here.",
            "Source: Murphmaxxing (@murphmaxxing), 10 ways your vibecoded app is getting sued, https://www.murphmaxxing.com/vault/10-ways-to-get-your-app-sued. The checklist lists ten pre launch checks: no privacy policy, privacy policy silent on collection, privacy policy silent on AI, unnamed third parties, promised deletion left in storage, public storage bucket, fake testimonials, cancel harder than signup, trial auto charge with no reminder, and a chatbot with no self-harm response. Figures and claims in the checklist are the creator's and are not verified here.",
        ],
    ),
    Policy(
        id="infrastructure.iam-least-privilege",
        family="infrastructure",
        summary="Cloud identities can do the actions the workload needs and nothing broader.",
        applies_when="Cloud, Kubernetes, or hosted deploy identities.",
        deployments=["cloud", "kubernetes", "railway"],
        categories=["infrastructure"],
        selector_mode="any",
        mandatory=[
            "Detect wildcard actions, wildcard resources, and long-lived admin keys attached to an app.",
            "Cap each identity to the actions and resource ARNs it uses. Split deploy credentials from runtime credentials.",
            "Deny, rather than rely on, a policy that grants * on * for an application workload. Remove unused privileges.",
            "Log identity changes with the principal hash and the action delta. Alert on new admin or wildcard grants.",
        ],
        recommended=[
            "Prefer workload identity or a short-lived role over a static access key in the environment.",
        ],
        anti_patterns=[
            "An application role with AdministratorAccess so a deploy will succeed.",
            "A CI job that uses the production admin key to run tests.",
        ],
        verification=[
            "A policy review or an automated check that fails on action * or resource * for the app role."
        ],
        evidence=["The role policy with wildcards absent, and the check output."],
        references=[
            "OWASP ASVS V4 Access Control",
            "CWE-269 Improper Privilege Management",
        ],
    ),
    Policy(
        id="infrastructure.spend-caps-and-rate-limits",
        family="infrastructure",
        summary="Every hosted app, including a static site with no users, has a hard spend cap and rate limits on anything that bills per request, bandwidth, or invocation, because a budget alert only reports spend and does not stop it.",
        applies_when="Apps, static sites, APIs, functions, or databases hosted on a platform that bills for bandwidth, requests, invocations, reads, or compute.",
        deployments=["cloud", "serverless", "railway", "netlify", "vercel", "static"],
        application_types=["web", "frontend", "api", "service", "static"],
        selector_mode="any",
        mandatory=[
            "List every billable meter the host or cloud provider charges for, such as bandwidth, requests, function invocations, database reads, and compute time, including meters on a free plan or a static site.",
            "Set a hard spend cap or usage limit that stops or refuses further billable work when it is reached, where the provider offers one. A budget alert on its own is not a cap.",
            "Rate limit public endpoints, forms, and downloadable assets per source and with a global cap, and put a CDN, cache, or platform DDoS protection in front of public traffic where the host supports it.",
            "Keep a budget alert as well, so a person is told early, and name who receives it.",
            "Where the provider has no hard cap, say so in the review and add the nearest limit the platform offers, such as a maximum instance count, a bandwidth limit, or turning off usage based billing.",
        ],
        recommended=[
            "Secure coding pattern: set the provider spend or usage limit in its billing or project settings, add rate limiting at the edge or in middleware for public routes, and record both settings in the deploy notes.",
            "Related: infrastructure.autoscaling-cost-cap caps replica counts, backend.circular-trigger-protection stops self triggering functions, and security.sms-pumping caps SMS spend.",
        ],
        anti_patterns=[
            "A launch with only a budget alert and no spend cap or usage limit.",
            "Assuming a site with zero users cannot run up a bill.",
            "A static site or free plan with no bandwidth or request limit and no protection against traffic floods.",
        ],
        verification=[
            "Show the spend cap or usage limit setting and the rate limit configuration, and confirm a request over the rate limit is refused."
        ],
        evidence=[
            "The list of billable meters, the cap setting, the rate limit setting, and the alert recipient."
        ],
        references=[
            "Source: Instagram reel by Omer | AI & Startups (@omerkhaaan), 14 December 2026, https://www.instagram.com/reel/Dg75BdYoAUQ/. The reel's closing checklist: spend caps and rate limits, keyboard and alt text, row level security on every table, consent before texting, and no self triggering functions. Figures and claims in the reel are the creator's and are not verified here.",
            "CWE-770 Allocation of Resources Without Limits or Throttling",
            "CWE-400 Uncontrolled Resource Consumption",
        ],
    ),
)
