# Contributing to CekAman

Thanks for contributing.

## Development Setup

1. Clone repo and create virtual environment.
2. Install dependencies from `requirements.txt`.
3. Run backend and frontend using commands in `README.md`.
4. Run tests before opening a PR.
5. Run leak check to avoid committing local machine/account paths:
   - `python scripts/check_no_local_paths.py`

## Branch and Commit Guidance

- Use small, focused pull requests.
- Keep commit messages clear and scoped, for example:
  - `fix(ollama): harden fallback parser`
  - `docs(readme): update architecture diagram`

## Pull Request Checklist

- [ ] Tests pass locally (`cd backend && pytest -q`).
- [ ] No secrets were added (`.env` must not be committed).
- [ ] No local machine path/account leak (`python scripts/check_no_local_paths.py` passes).
- [ ] Docs updated for behavior/config changes.
- [ ] Backward compatibility is maintained unless explicitly discussed.

## Coding Notes

- Preserve fallback-first behavior (heuristic path must stay operational).
- Keep URL analysis static-only; do not introduce automatic hostile-link browsing.
- Add tests for risk scoring changes and parser behavior changes.

## Reporting Bugs

When opening an issue, include:
- Reproduction input (sanitize sensitive data)
- Actual result and expected result
- Runtime context (env flags, model, logs)
- Minimal traceback/log snippet if available

## First Contribution Ideas

- Add unit tests for uncovered modules (`link_agent`, `image_agent`).
- Improve frontend modularity by splitting `frontend/index.html` JS/CSS.
- Expand false-positive/false-negative benchmark samples.
