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
)
