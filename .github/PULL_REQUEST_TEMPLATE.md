# Pull request

Thank you for contributing to the network tools toolkit.

## What does this change?

<!-- Describe the change and, if it affects the behaviour, the previous behaviour. -->

## Related issue

<!-- Closes #123 -->

## Checklist

- [ ] The code passes `ruff check .` and `ruff format --check .`
- [ ] The code passes `mypy src/network_tools`
- [ ] New behaviour is covered by tests (`pytest`)
- [ ] The coverage does not fall below the project target
- [ ] The tests do not require access to a customer network
- [ ] Every new or changed module carries the file header
- [ ] The README and the documentation are updated where needed
- [ ] No credentials, customer data or real IP addresses are part of the change
- [ ] New strings that leave the process go through `network_tools.core.redaction`

## Notes for the reviewer

<!-- Anything that deserves a closer look, known limitations or open questions. -->
