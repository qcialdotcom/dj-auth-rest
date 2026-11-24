# dj-auth-rest

`dj-auth-rest` is a Python package for building complete, production-ready authentication into Django REST applications.

The project is under active development. Its planned capabilities include account security, TOTP-based authentication, two-factor authentication, social authentication, password recovery, and other essential account workflows.

## Project status

This repository is currently in the planning stage. APIs and implementation details may change without notice. A production-ready release is not yet available.

## Requirements

- Python 3.12 or newer
- Django
- Django REST Framework

The framework dependencies will be declared in `pyproject.toml` when the implementation is released.

## Installation

Once published, install the package with pip:

```bash
python -m pip install dj-auth-rest
```

Source builds can be created with `uv`:

```bash
uv build
```

## Development

Clone the repository and create the development environment:

```bash
git clone https://github.com/QcialDotCom/dj-auth-rest.git
cd dj-auth-rest
uv sync --all-extras
```

Run the test suite:

```bash
uv run pytest
```

Build the source distribution and wheel:

```bash
uv build
```

## Package layout

```text
src/dj_auth_rest/  Python package source
tests/             Automated tests
pyproject.toml     Package and tool configuration
```

## Contributing

Contributions are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md) before opening an issue or pull request.

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE).

## Links

- [Documentation](https://QcialDotCom.github.io/dj-auth-rest/)
- [Repository](https://github.com/QcialDotCom/dj-auth-rest)
- [Issue tracker](https://github.com/QcialDotCom/dj-auth-rest/issues/)
- [Qcial](https://qcial.com)