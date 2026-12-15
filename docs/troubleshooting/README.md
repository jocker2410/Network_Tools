# Troubleshooting guides

Each guide follows the same structure: symptom, hypotheses, measurement, how
to interpret the result, solution. They are written in a way that they can be
used as documentation for a change ticket.

| Guide | Symptom |
|---|---|
| [TLS certificate problems](tls-certificate.md) | Browser warning, expired certificate, missing intermediate CA |
| [Firewall change verification](firewall-change.md) | A new rule was created but the application still does not work |
| [Split DNS](split-dns.md) | The application is reachable by IP, but not by hostname |
| [Service unavailability](service-unavailability.md) | "Is the service down or is it the network?" |

## The question every guide answers

The most expensive mistake in network troubleshooting is to treat a symptom as
a cause. "The connection times out" is an observation. "The firewall blocks
the port" is a hypothesis.

`nettools` therefore reports both levels separately:

* the **measurement** is always confirmed - it either happened or it did not
* the **interpretation** is at most likely and always names the alternative
  explanations

When a guide tells you to confirm a result with the firewall logs or with a
second measurement point, that is not a formality. A timeout has at least four
plausible causes, and only one of them is the firewall.
