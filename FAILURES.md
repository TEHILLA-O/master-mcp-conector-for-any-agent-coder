# Failure modes, fixes, and results

Honest engineering notes for this project. Nothing here is invented for polish.

## What can go wrong

- **A leaked bearer token.** Tokens are static, with no expiry and no per user identity. Impact: full access until the environment variable is changed and the process restarted. Mitigation: `GUARDIAN_AUTH_TOKEN_PREVIOUS` allows rotation, the example placeholder is rejected at startup, and logs go through a redaction filter.
- **Prompt injection in submitted text.** Impact: an agent tries to talk the server into skipping a gate. Mitigation: the server cannot run code, shell or SQL or fetch URLs, so the scan only reports a match, and a gate still needs evidence. Text matching can miss a reworded instruction.
- **Reading "no findings" as "safe".** A review is not a complete security audit, and UI review does not see pixels.
- **Rate limits and counters across replicas.** Both are per process, so running more than one instance weakens the limit and splits the `/health` numbers.
- **OAuth clients following the metadata.** The protected resource metadata points at an issuer that does not issue tokens yet, so those clients will not get one.

## What went wrong

Nothing recorded yet beyond the limits above.

## Results

- 30 November 2026: the Railway deployment's `/health` endpoint answered with status ok.
