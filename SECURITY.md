# Security Policy

## Supported Scope

This project is currently maintained as an MVP prototype.
Security issues in active default branch code are in scope.

## How to Report a Vulnerability

Please do **not** open a public issue for sensitive vulnerabilities.

Instead, report privately to maintainers with:
- description of vulnerability
- impact assessment
- reproduction steps
- suggested mitigation (if known)

If no private channel is listed yet, open a minimal public issue asking for a
private reporting contact, without disclosing exploit details.

## What to Expect

- Initial triage acknowledgement target: within 72 hours.
- Fix timeline depends on severity and maintainer availability.
- Public disclosure is preferred only after a patch or mitigation is available.

## Hardening Priorities (Current)

- Restrict CORS configuration for non-local deployments.
- Add upload size/type limits and rate limiting.
- Maintain strict secret hygiene (`.env` must remain local-only).
- Expand tests for parser edge cases and scoring regressions.
