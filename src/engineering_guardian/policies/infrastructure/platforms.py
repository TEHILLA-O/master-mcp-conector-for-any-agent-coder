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
        ],
        recommended=["Serve private objects through a short-lived signed URL."],
        anti_patterns=[
            "A bucket policy with Principal * on user uploads.",
            "A backup bucket left public so a script can wget it.",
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
)
