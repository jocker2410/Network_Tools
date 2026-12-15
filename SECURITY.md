# Security policy

## Supported versions

| Version | Supported |
|---|---|
| 0.2.x | yes |
| 0.1.x | no |

## Reporting a vulnerability

Please report security issues privately. Open a
[GitHub security advisory](https://github.com/jocker2410/Network_Tools/security/advisories/new)
instead of a public issue. Include a description, the affected version, and a
reproduction if possible. You will receive an acknowledgement within seven
days.

## Scope of the tools

The toolkit is intended for systems that you are authorised to test. It is
built with the following constraints:

* **No implicit targets.** There is no default scan range and no request to a
  third party system without an explicitly named target. The tools refuse to
  run without one.
* **No persistence.** The tools only read state, they never change a
  configuration on a target system.
* **Central redaction.** Authorization headers, cookies, API tokens, proxy
  credentials and secret URL parameters are masked in one place
  (`network_tools.core.redaction`) before the terminal output, before the log
  file and before every export. A credential does not reach a report.
* **No response body by default.** The body of an HTTP response is only part
  of the output when a preview is requested explicitly with `--body-preview`.
* **Bounded runtimes.** Every network operation has an explicit timeout.
  `nettools monitor` runs until it is interrupted, but a single cycle is
  always bounded.
* **No shell interpolation.** Command line tools are invoked with an argument
  list, never with a shell string built from user input. The nmap arguments
  are validated and allow listed.

## Data handling

Reports can contain internal host names, IP addresses and certificate
details. Treat them as confidential:

* Do not attach reports from a customer environment to a public issue.
* Use the documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`,
  `2001:db8::/32`) in examples and documentation.
* The repository runs a secret scan in the CI pipeline. Committed credentials
  or customer data are treated as an incident.
* Runtime artefacts - inventories, neighbour tables, monitor state files, log
  files, packet captures and generated reports - are excluded by
  `.gitignore`. A file that was committed by mistake has to be removed from
  the index explicitly, because a rule in `.gitignore` does not untrack a file.
