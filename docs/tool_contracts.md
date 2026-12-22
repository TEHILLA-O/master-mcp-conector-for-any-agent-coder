# Tool contracts

All tools accept one object argument and return a model with `contract_version`, `policy_version`, and `server_version`. Invalid objects are rejected by the schema. Extra fields are rejected.

| Tool | Call it when | Argument | Result |
| --- | --- | --- | --- |
| `guardian_route_skills` | First, before loading skills or the policy catalog | `RouteSkillsRequest` | At most three matches: id, score, reasons, when to use, related policy ids, and the load tool. Empty or unmatched tasks return `matched: false` and a fallback |
| `guardian_start_task` | A task is about to start | `TaskContext` | Category, policies, phases, gates, next action |
| `guardian_get_standards` | You need the matching rules | `StandardsQuery` | A subset of the catalog |
| `guardian_plan_implementation` | Before editing | `TaskContext` | Approach, alternatives, constraints, definition of done, primitives rule, and design-engineering rules when the task builds UI |
| `guardian_review_changes` | A diff exists | `ReviewInput` | Findings from the submitted text |
| `guardian_review_security` | The change touches security | `ReviewInput` | Security findings and unconfirmed policies |
| `guardian_review_performance` | Speed or load is in scope | `ReviewInput` with measurements | Assessments of supplied numbers only |
| `guardian_review_ui` | The change has a UI | `ReviewInput` | Static findings, a visual plan, design-engineering rules, and a Before / After / Why table |
| `guardian_plan_verification` | Before claiming tests ran | `VerificationQuery` | Commands for the coding agent |
| `guardian_evaluate_evidence` | Check output exists | `EvidenceQuery` | Gate statuses and readiness |
| `guardian_generate_skill` | A workflow is repeated | `SkillRequest` | Files to review, not an install |
| `guardian_complete_task` | The task is ready to close | `CompletionInput` | Readiness from the evidence |
| `guardian_ingest_tool_output` | A tool already ran | `ToolIngestRequest` | A check record and SARIF findings, or an inconclusive claim |
| `guardian_compare_regression` | Two revisions have check results | `RegressionRequest` | INTRODUCED, PRE_EXISTING, RESOLVED, REGRESSED, or UNDETERMINED |
| `guardian_check_architecture` | Import edges are known | `ArchitectureRequest` | Rules the stack justifies, and violations |
| `guardian_review_compatibility` | An API or migration changed | `CompatibilityRequest` | Breaking changes and destructive SQL |
| `guardian_review_reliability` | Failure behavior is in scope | `ReliabilityRequest` | Guidance for the declared system only |
| `guardian_review_design` | A UI has product context or browser evidence | `DesignRequest` | Checklist rows. Pixels are not inspected |
| `guardian_generate_ci` | A workflow file is wanted | `CiRequest` | YAML text, not a commit |
| `guardian_compare_benchmark` | Baseline and Guardian scores exist | `BenchmarkRequest` | Direction and sample-size uncertainty |
| `guardian_review_policies` | Constraints may disagree | `ConflictRequest` | Conflicts. The catalog is unchanged |
| `guardian_propose_policy_change` | A policy edit is proposed | `PolicyProposalRequest` | A proposal with `applied: false` |
| `guardian_disclose_payload` | Before sending code to the remote server | `DisclosureRequest` | Field names and sizes, not file bodies |
| `guardian_suggest_models` | Before selecting a model | `SuggestModelsRequest` | Tiers, a non-premium default, `requires_authorization` on premium rows, and policy `general.model-cost-authorization`. No provider call. The caller chooses |
| `guardian_suggest_skills` | After the router named a bundled skill, or to load skill text | `SuggestSkillsRequest` | Matching bundled skills. `detail=full` includes skill text. Prefer `guardian_route_skills` first |

`RouteSkillsRequest.task` is the task description. Optional hints are `stack`, `file_paths`, `stage`, and `limit`. `limit` defaults to 3 and is clamped to 1..3.

`ReviewInput.files` and `diff` are the only code Guardian sees. `screenshots` are references. `measurements` are the caller's numbers.

Readiness:

- `VERIFIED`: every required applicable gate is `PASS`.
- `BLOCKED`: a required gate is `FAIL`.
- `PARTIALLY_VERIFIED`: at least one required gate passed, and another is missing or inconclusive.
- `UNVERIFIED`: no required gate passed, and none failed.

Check status is `PASS`, `FAIL`, `NOT_RUN`, `INCONCLUSIVE`, or `NOT_APPLICABLE`. Two records for the same gate that disagree (`PASS` and `FAIL`) become `INCONCLUSIVE` and are listed under conflicts.

Skill files are returned in the response. `install_allowed` is false when the content has a dangerous command, a secret, a URL, or a hidden instruction. The path is always under `.cursor/skills/<slug>/` or `.claude/skills/<slug>/`.
