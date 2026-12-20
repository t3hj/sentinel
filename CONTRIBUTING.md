# Contributing to Sentinel

Thanks for helping improve Sentinel.

## Before you start

- Search existing issues first, and open an issue for larger changes before writing code.
- Keep changes focused: one fix or feature per pull request.
- Scoring is deterministic by design. Do not add model-based decisions to the risk score, verdict or remediation path; new signals must be fixed, explainable rules.
- Never commit secrets. Copy `.env.example` for local configuration, and keep simulated remediation simulated.

## Two-minute test check

```bash
npm ci
npm test
```

## Pull requests

- Describe what changed and why, and link the related issue.
- For scoring changes, show the before/after score for a sample incident and add or update a unit test.
- Include a screenshot for visible UI changes.
