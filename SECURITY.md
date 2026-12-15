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
* **No credential handling.** Proxy credentials may be passed in the proxy
  URL, but they are masked in every message and in every export.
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
