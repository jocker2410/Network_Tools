# Firewall change verification

**Symptom:** a firewall rule was changed or created, but the application
still does not work - or a service that should be blocked is still reachable.

## Measurement

The verification matrix describes what *should* be possible and what *should
not* be possible:

```yaml
# configs/examples/firewall_rules.yaml
project: Firewall Change Verification

targets:
  - name: HTTPS/443
    host: 192.0.2.10
    protocol: tcp
    port: 443
    expected: allow

  - name: SSH/22
    host: 192.0.2.30
    protocol: tcp
    port: 22
    expected: deny
```

```bash
nettools firewall --config configs/examples/firewall_rules.yaml \
    --json firewall-report.json --html firewall-report.html
```

## Interpreting the result

| Service | Expected | Actual | Result | Interpretation |
|---|---|---|---|---|
| HTTPS/443 | allow | OPEN | PASS | The service is reachable as planned |
| MySQL/3306 | allow | TIMEOUT | FAIL | The path is blocked or the service is down |
| SSH/22 | deny | TIMEOUT | UNKNOWN | Consistent with a block, but not proven |
| RDP/3389 | deny | OPEN | FAIL | The rule does not take effect |

The three outcomes mean different things:

**PASS** - the measured behaviour matches the expectation.

**FAIL** - the measurement contradicts the expectation. For an expected
`allow` this means the path does not work. For an expected `deny` it means
the rule does not have the intended effect.

**UNKNOWN** - the measurement is not conclusive. This is the important case:

> A TCP timeout is consistent with a packet that was dropped by a firewall,
> but it is also consistent with a service that is not listening behind a
> load balancer, an overloaded host, a wrong route or a broken VPN tunnel.

A single measurement point therefore cannot confirm a block. To do so:

1. Check the firewall logs for the packet and its drop reason.
2. Measure from a second network zone. If the service is reachable from
   another zone but not from this one, the block is local to the path.
3. On the target itself, verify that the service is running and listening on
   the expected address and port.

`nettools tcp 192.0.2.30 --port 22` from a different zone produces the
comparison in seconds.

## UDP is different

A UDP probe that receives no answer is not conclusive: the service may simply
be silent. The tester reports such a case as `UNKNOWN` and recommends a
protocol specific test - for example a DNS query with `dig` or an SNMP GET
with `snmpget` - instead of pretending that the port is open.

Only an ICMP port unreachable proves that the port is closed. The tool
distinguishes this case and reports it as `REFUSED`.

## Solution and prevention

1. Define the release matrix **before** the change, not afterwards. The
   matrix is the acceptance criterion of the change.
2. Run the verification from a measurement point inside every affected
   segment, not only from the administration network.
3. Archive the report. The HTML report is self contained and can be attached
   to the change ticket as evidence.
4. Repeat the same verification after the next firewall change. A comparison
   against a baseline makes an unintended difference visible:

```bash
nettools firewall --config rules.yaml --json after.json
```

## Long term: distributed probes

A single probe can only see its own path. For a segmented network the
verification has to run from every zone. The firewall matrix format is
designed for that: run the same configuration on several probes and merge the
JSON reports. The merged result is the real acceptance criterion of a
segmentation project.
