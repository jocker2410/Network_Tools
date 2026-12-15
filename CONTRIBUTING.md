# Contributing

Thank you for taking the time to improve the network tools toolkit.

## Development setup

```bash
git clone https://github.com/jocker2410/Network_Tools.git
cd Network_Tools
python -m venv .venv
.\.venv\Scripts\Activate.ps1      # Windows
source .venv/bin/activate          # Linux and macOS
pip install -e ".[dev]"
```

## Before you open a pull request

```bash
ruff check .                 # linting
ruff format --check .        # formatting
mypy src/network_tools       # static type checking
pytest -q                    # tests
pytest --cov=network_tools --cov-branch --cov-report=term-missing   # with coverage
```

All commands have to pass. The CI pipeline runs exactly these checks on Ubuntu
and on Windows with Python 3.11 to 3.14, audits the dependencies, scans the
repository for secrets, builds the package, installs the resulting wheel and
runs the command line interface as a smoke test.

## Code conventions

* Every module starts with the file header:

  ```python
  #   File:       example.py
  #   Created by: jocker2410
  #   Created:    2026/12/15 09:25:17 by jocker2410
  #   Updated:    2026/12/15 09:25:17 by jocker2410
  ```

* Type hints on every function, `X | None` instead of `Optional`.
* Docstrings in Google style, every public function.
* Line length 100 characters.
* Modules never print to stdout and never write files implicitly. They return
  results and let the caller decide.
* Every network operation has an explicit timeout.
* New findings carry a `recommendation` and, where the cause is not proven,
  a `confidence` below `CONFIRMED`.
* Every value that leaves the process as a string goes through
  `network_tools.core.redaction`, so that a credential cannot reach the
  terminal, the log file or an export.

## Adding a new tool

1. Create `src/network_tools/modules/<name>.py` with the file header.
2. Define a report dataclass with a `to_dict()` method.
3. Implement `analyse_<name>(...) -> tuple[<Name>Report, ToolResult]`.
4. Add one `CheckResult` per finding and fill `result.summary`.
5. Register the command in `src/network_tools/cli.py`.
6. Add unit tests in `tests/unit/` and, if sockets are involved, an
   integration test in `tests/integration/` that starts a local service.
7. Document the tool in the README and, if it solves a recurring problem, in
   `docs/troubleshooting/`.

## Tests

* The test suite must not require internet access. Start a local service
  instead - see `tests/conftest.py`.
* Tests must not contain customer data, real IP addresses or credentials.
  Use the documentation ranges `192.0.2.0/24` and `198.51.100.0/24`.
* Every bug fix should come with a test that reproduces the bug.
* A test that needs a reachable external system is marked with `live`. It is
  not part of the default suite and is only executed on request with
  `pytest -m live`.

## Reporting security issues

Please do not open a public issue for a security problem. See
[SECURITY.md](SECURITY.md).
