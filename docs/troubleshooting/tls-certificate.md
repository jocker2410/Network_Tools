# TLS certificate problems

**Symptom:** a browser or an API client reports a certificate warning, or a
certificate that is about to expire causes a noisy incident.

## Measurement

```bash
nettools tls firewall.example.com --port 443
```

The analyzer always retrieves the certificate, even when it is invalid - an
expired certificate is exactly the case that has to be visible. The validation
result is reported separately.

```bash
nettools tls firewall.example.com --port 443 \
    --ca-file /etc/pki/internal-ca.pem \
    --warn-days 30 --critical-days 7 \
    --json tls-report.json
```

## Interpreting the result

| Finding | Meaning | Next step |
|---|---|---|
| `Hostname verification: FAIL` | The name is not in the SAN list | Order a certificate with the correct name |
| `Certificate chain: FAIL` + "unable to get local issuer certificate" | The server does not send the intermediate CA | Install the intermediate certificate on the appliance |
| `Certificate chain: FAIL` + "certificate has expired" | The chain is broken because of the leaf | Renew the certificate |
| `Remaining validity` below the critical threshold | The expiry is imminent | Schedule the renewal now |
| TLS 1.0 or 1.1 in the accepted versions | Obsolete protocol versions are still enabled | Restrict the protocol versions |

The chain check uses a second, verifying handshake. If it cannot be performed
- for example because the appliance closes the connection - the result is
reported as `not checked` instead of as a pass.

## Distinguishing the causes

The most frequent cause of "the certificate is not trusted" is **not** an
expired certificate but a **missing intermediate certificate**. The server
sends only the leaf certificate, the client cannot build the path to a root
certificate it trusts, and the error message points at the leaf instead of at
the missing link.

To confirm this, compare the chain the server sends with the chain that is
expected:

```bash
openssl s_client -connect firewall.example.com:443 -showcerts </dev/null
```

If only one certificate is shown, the intermediate is missing on the server.

A second frequent cause is a **TLS inspection proxy**. The certificate is
valid, but the issuer differs from the expected one:

```bash
nettools proxy https://app.example.com --proxy http://proxy.corp:3128
```

The comparison between the direct and the proxied issuer makes the inspection
visible.

## Special case: the appliance serves several names

A firewall web interface often serves one certificate for every virtual host.
If the certificate does not match the requested name, compare the certificate
with and without SNI:

```bash
openssl s_client -connect 192.0.2.10:443 -servername firewall.example.com </dev/null
openssl s_client -connect 192.0.2.10:443 </dev/null
```

Different fingerprints mean that the appliance selects the certificate
depending on the SNI name. In that case the name that is missing in the SAN
list has to be added to the certificate.

## Solution and prevention

1. Order a certificate that contains every name in use, including the
   internal names and the short host name.
2. Install the complete chain - leaf plus intermediate - on the appliance.
3. Automate the check with `nettools tls --targets-file` and export the result
   as JSON. A nightly run with a warning threshold of 30 days replaces the
   surprise on the expiry date.
4. Record the fingerprint of the expected certificate in the configuration
   management and compare it during the change, which detects an unintended
   replacement.
