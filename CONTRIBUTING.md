# Contributing to dj-auth-rest

Thank you for helping build `dj-auth-rest`, a Django REST authentication package.

## Before you start

- Check existing issues and pull requests to avoid duplicate work.
- Open an issue for significant features or behavior changes before implementation.
- Keep changes focused and related to the current issue.
- Do not add secrets, credentials, or environment-specific configuration.

## Development setup

Use Python 3.12 or newer and [uv](https://docs.astral.sh/uv/) for local development.

```bash
git clone https://github.com/QcialDotCom/dj-auth-rest.git
cd dj-auth-rest
uv sync
```

## Making a change

1. Create a branch from the latest main branch.
2. Implement the change in `src/dj_auth_rest/`.
3. Add focused tests for behavior that is new or could regress.
4. Update `README.md` and relevant API documentation.
5. Run formatting, tests, and the package build.
6. Open a pull request with a clear summary and test results.

Suggested branch names:

- `feature/short-description`
- `fix/short-description`
- `docs/short-description`
- `test/short-description`

## Code guidelines

- Follow PEP 8 and keep the codebase consistently formatted.
- Use type hints for public APIs and meaningful internal functions.
- Add docstrings to public modules, classes, and functions.
- Keep Django and REST Framework integration explicit and testable.
- Prefer small, reusable components over framework-specific shortcuts.
- Do not copy deprecated APIs or implementation patterns into new code.
- Keep authentication secrets and security-sensitive values out of logs and examples.

## Testing

Tests should live under `tests/` and use names beginning with `test_` or ending with `_tests.py`.

```bash
uv run pytest
```

For packaging changes, also verify both build outputs:

```bash
uv build
```

## Pull requests

A pull request should include:

- The problem being solved.
- A summary of implementation changes.
- Links to related issues.
- Tests added or updated.
- Validation commands and results.

Keep commits focused. Avoid unrelated formatting or dependency changes in a feature pull request.

## Reporting bugs

Before submitting an issue, verify that the issue is reproducible with the current repository.

Include:

- The exact package behavior and expected behavior.
- Minimal reproduction steps.
- Python and Django/DRF versions.
- Relevant traceback or build output.
- Any security-sensitive details should be reported privately to the maintainers instead of posted publicly.

## Documentation

Keep documentation synchronized with code. Remove outdated setup instructions and names rather than preserving duplicate examples.

## Questions

- Open a GitHub Discussion if discussions are enabled.
- Use an issue for a reproducible bug or concrete feature request.
- Email: contact@qcial.com

By contributing, you agree that your contributions will be licensed under the MIT License used by this project.