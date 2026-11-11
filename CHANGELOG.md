# Changelog

## 1.1.0

Policy catalog `2026.11.1`. Contract `1.0` is unchanged: new request fields are optional and new tools are additive.

- Check records now carry tool, revision, exit code, attestation, and a trust class. A pass without those fields is an agent assertion. At MEDIUM and above it does not satisfy a required gate.
- SARIF documents are ingested as submitted. A failed invocation contributes no findings. Guardian still does not run the scanner.
- Regression snapshots are classified. Architecture rules are suggested only for a declared boundary. API and SQL diffs report breaking and destructive changes.
- Reliability and design guidance follow the declared system. Design review does not claim to have seen pixels.
- GitHub Actions workflow text uses `contents: read` and names no secrets. Branch protection remains a repository setting.
- Benchmark comparison reports direction and sample size. It does not run the suite or emit a quality percentage.
- Policy conflicts are reported. Proposals stay unapplied. Rollback target for the catalog is `2026.11.0`.
- Payload disclosure lists fields and sizes. This build still stores nothing and does not log source.

## 1.0.0

Initial MCP server: policy selection, heuristic review, evidence gates, skill proposals, and the authenticated Streamable HTTP transport.
