# Split DNS

**Symptom:** an application is reachable by IP address, but not by hostname.
The same hostname works on another device, in another VLAN or from the
management network.

## Measurement

```bash
nettools dns app.example.com
nettools dns app.example.com --server 192.0.2.53 --server 198.51.100.53
```

The second command queries several resolvers separately and reports the
answer and the response time of each one. That is the fastest way to find a
resolver that does not know the name.

## Interpreting the result

| Finding | Interpretation |
|---|---|
| `NXDOMAIN` from one server, `NOERROR` from another | The zone is only served by one resolver - classic split DNS |
| All servers return `NOERROR`, but the system resolver fails | The host uses a different resolver than the tested one |
| The system resolver returns a different address than the tested server | A resolver with a different view is in the path |
| One server answers noticeably slower | That resolver is the reason for the slow name resolution |
| `CNAME` chain ends outside the expected zone | An alias points to an internal name that the client cannot resolve |

The comparison between the queried resolver and the system resolver is the
central finding. Both results can be correct at the same time - that is
exactly what split DNS means - but the client has to use the right one.

## Possible causes

1. **The client uses a different resolver than expected.** Windows resolves
   in the order of the interface metrics; a VPN adapter or a Hyper-V switch
   can win over the corporate DNS. `nettools interfaces` shows the DNS
   servers of every interface together with the routes.
2. **The zone is only known to the internal resolver.** The public resolver
   answers `NXDOMAIN`, which is correct for the internal name.
3. **The VPN client only overrides the routes, not the DNS.** The tunnel
   comes up, the routes are correct, but the name still goes to the wrong
   resolver.
4. **A split horizon zone was changed.** A record was moved from the
   internal zone to the DMZ, or a new internal name was introduced without
   adding it to the internal zone.

## Next steps

```bash
# Which resolver does this client actually use?
nettools interfaces

# What does the internal resolver answer?
nettools dns app.example.com --server 192.0.2.53 --trace

# Is the route to the target correct?
nettools diagnose app.example.com --port 443
```

The `trace` option follows the delegation from the root server to the
authoritative server. It shows which zone the name is resolved in, which is
often the quickest way to recognise a split horizon zone.

## Solution

* Document the intended resolver per segment and compare it with the
  configuration of the client.
* For VPN clients, configure the resolver together with the routes, and check
  the resulting interface configuration with `nettools interfaces`.
* Record the DNS configuration of a segment in the configuration management
  and compare it after every change, the same way the firewall matrix works.
