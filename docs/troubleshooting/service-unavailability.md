# Service unavailability

**Symptom:** a service is reported as unreachable. The question is whether the
service is down, the network is broken, or something in between blocks the
request.

## Measurement

```bash
nettools tcp app.example.com --port 443 --timeout 5
```

## Interpreting the result

The status is classified, because "offline" is not a diagnosis:

| Status | What actually happened | Possible causes |
|---|---|---|
| `OPEN` | The connection was established | - |
| `REFUSED` | The host answered with a RST | The service is not listening, or a local policy rejected the connection |
| `TIMEOUT` | No answer at all | Filtering firewall, wrong route, dead service behind a load balancer, saturated host |
| `DNS ERROR` | The name could not be resolved | The reachability of the service was not even tested |
| `UNREACHABLE` | The router reported host or network unreachable | The problem is on the routing level |
| `RESET` | The peer reset the connection | An IPS, a TLS inspection device or a service that aborts the handshake |

The difference between `REFUSED` and `TIMEOUT` is the most important one:

* **`REFUSED` proves that the path works.** The packet arrived, the host
  answered. The problem is on the target, not on the network.
* **`TIMEOUT` proves nothing about the path.** The packet could have been
  dropped anywhere between the source and the destination.

## Systematic check with the monitor

For a service that has to stay up, the monitor keeps the history and the
uptime:

```bash
nettools monitor --config configs/examples/monitor_targets.yaml
```

It distinguishes the states, records every state change and calls a webhook
when something changes. The uptime history makes a short interruption visible
even if nobody was watching at that moment.

Compare the current state with a known good baseline:

```bash
nettools monitor --config targets.yaml --baseline baseline.json
```

## Systematic check with the workflow

```bash
nettools diagnose app.example.com --port 443
```

The workflow walks through the layers and stops at the first failing one:

1. Local network configuration - is this client even correctly connected?
2. DNS resolution - does the name exist?
3. Routing and source IP - is there a path, and which source IP is used?
4. Gateway reachability - is the first hop alive?
5. TCP connection - is the service listening?
6. TLS validation - is the certificate valid?
7. HTTP application - does the application answer?

Because the layers build on each other, the first failing layer is already
the answer. The workflow reports the confirmed observation and the possible
causes separately.

## Solution

Depending on the classification:

* **`REFUSED`** - check the service on the target. If the service is supposed
  to run, start it; if it is not, the firewall is working as intended.
* **`TIMEOUT`** - confirm with the firewall logs and from a second network
  zone before changing any rule. Only then is it a firewall problem.
* **`DNS ERROR`** - the network was never involved. Fix the name resolution
  first.
* **`UNREACHABLE`** - check the routing and the segmentation.
* **`RESET`** - look for an intrusion prevention system or a TLS inspection
  device in the path.

## Prevention

* Define the expected services of every segment as a monitor configuration.
  The same file is used for the availability monitoring and for the acceptance
  check of a change.
* Record the baseline after every approved change. A deviation from the
  baseline is then visible immediately instead of during the next incident.
