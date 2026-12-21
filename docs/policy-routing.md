# Static routes and policy routing (experimental)

The Routing tab manages a separate Linux Netlink policy manager backed by the
existing SQLite database. An empty database does not install any policy entries.
The optional `-policy-config /etc/dns-route/policy.json` flag selects legacy
read-only file mode. The file is read at process start; restart after editing.

Example (illustrative addresses, use your real topology and rule priorities):

```json
{
  "routes": [
    {"destination":"192.0.2.0/24","table":100,"device":"wg0","source":"192.0.2.2","scope":"link"},
    {"destination":"0.0.0.0/0","table":100,"device":"wg0","gateway":"192.0.2.1","source":"192.0.2.2"},
    {"destination":"::/0","table":254,"device":"wg0","gateway":"2001:db8::1","source":"2001:db8::2"}
  ],
  "rules": [
    {"family":4,"priority":1000,"table":101},
    {"family":4,"priority":1100,"mark":768,"table":100},
    {"family":4,"priority":1200,"source":"198.51.100.0/24","table":100}
  ]
}
```

All routes require explicit interface name, CIDR and table (254 = main).
Gateway, preferred source, scope (link/global) and metric are optional.
IPv6 metric defaults to 1024. Rules require IPv4/IPv6 family, unique positive
priority within each family, and table; source, destination, mark, mask, iif
and oif are optional. Marks/masks are JSON integers (0x300 = 768, 0x400 = 1024).
A mark without mask uses all 32 bits.

Direct routes are installed before gateway routes; rules follow. The manager
subscribes to route, rule, link and address multicast events, coalesces events
with a two-second cadence, retries pending state and resynchronizes every
minute as a safety net. Missing interfaces are nonfatal. Check logs for
POLICY_PENDING, POLICY_ROUTE_ENSURED, POLICY_RULE_ENSURED, POLICY_NETLINK_RETRY.

Route protocol 196 is reserved locally for this manager; its routes are
excluded from the DNS kernel snapshot. Static BGP export is controlled separately
by the per-route `announce_bgp` boolean (default false). Keep the static routing
tables distinct from the DNS-managed route table to avoid prefix collisions.
Identical pre-existing boot/static routes are adopted; differing foreign routes
or conflicting rule priorities are reported without replacement. Existing
matching rules are reused. Existing duplicate identical rules are not removed.
The manager does not flush foreign routing state or remove entries on shutdown.
SQLite edits remove matching managed objects; file mode never automatically
removes retired entries. This avoids disruptive cleanup during service restarts.

Migration: collect `ip -4 rule show`, `ip -6 rule show`, and routes in the
relevant tables, including actual IPv6 interfaces/metrics. Reuse existing
priorities, check for duplicates or conflicts and ensure DNS-managed table
does not overlap. Preserve the existing systemd command arguments and import the JSON in Routing.
Test with local console access, compare before/after state
and deliberately remove a test route/rule in an isolated namespace. Do not
disable the previous script until the new manager has been verified; inspect
its ExecStop first. Other network managers can still cause transient outages
or persistent contention if they repeatedly delete the same objects.

Run unit tests with `go test ./...` and `go test -race ./...`.
The mock tests do not require CAP_NET_ADMIN; real kernel/network manager
integration needs separate validation.

To test real Netlink deletion and repair in an isolated Linux network namespace:

```sh
go test -c -o /tmp/dns-route-policy.test
sudo unshare --net env DNS_ROUTE_POLICY_NETNS_TEST=1 /tmp/dns-route-policy.test -test.run '^TestPolicyNetNS(Restore|SQLite)$' -test.v
```

This test is skipped by default and is enabled in the feature branch CI.

## Monitoring

The existing `/metrics` endpoint exports `dns_route_static_routes_*` and
`dns_route_policy_rules_*` configured, active, pending and restored counters,
plus `dns_route_policy_reconcile_errors_total`. Initial installations are
not counted as restorations; active/pending reflect the last reconciliation.
Policy metrics are present in both SQLite and file modes.

## Optional BGP announcement

Add `"announce_bgp": true` to an individual static route to originate its exact
prefix through the existing embedded BGP speaker. Omitted or false means no
static BGP announcement. This works in kernel+bgp and bgp-only route modes,
subject to the configured BGP IPv4/IPv6 family flags and next hops. In kernel-only
mode the flag has no effect. Even in bgp-only mode the policy manager installs
the static route in the local kernel first.

The static prefix is desired only after its kernel route was verified or
installed. If repair fails it is withdrawn (unless DNS independently owns the
same prefix); after recovery it is announced again. DNS snapshot reloads
preserve static intent and speaker reconfiguration republishes it. Multiple
static routes for the same prefix produce one BGP announcement when any
opted-in route is ready. Turning off the flag in the web UI withdraws the
static intent without deleting the kernel route (file mode requires restart). Be careful when opting in
default routes or private networks: verify peer export policy and next hops.

## SQLite and web administration

By default, the Routing tab (`/routing`) uses the existing SQLite database.
The `policy_entries` table is created automatically. Empty databases do not
install any policy routes or rules. Use the tab to add, edit, enable, disable
or delete routes and rules, including the per-route Announce BGP checkbox.
JSON import appends a validated configuration atomically. Duplicate enabled
routes or rule priorities reject the whole transaction. Changes are applied
by the policy worker without restarting DNS; refresh the page for status.
The Reload → Reload routing menu action requests a worker pass (coalesced)
and returns to the current admin page.

The legacy `-policy-config` flag remains supported as an explicit read-only
file mode; remove it from ExecStart to switch to SQLite, then import the JSON
in the Routing tab. It is not automatically merged with SQLite entries.

SQLite edits retire superseded objects in a durable cleanup journal. Only
matching protocol-196 kernel objects are removed; identical foreign rules
reused during migration are not deleted. Failed cleanup is retried and visible
as retired entries. Neither mode deletes configured routes on process shutdown.
Keep the admin listener restricted to trusted administrators; it can change
host routing, including default routes and BGP advertisements.
 -test.v
```

This test is skipped by default and is enabled in the feature branch CI.

## Monitoring

The existing `/metrics` endpoint exports `dns_route_static_routes_*` and
`dns_route_policy_rules_*` configured, active, pending and restored counters,
plus `dns_route_policy_reconcile_errors_total`. Initial installations are
not counted as restorations; active/pending reflect the last reconciliation.
Policy metrics are present in both SQLite and file modes.

## Optional BGP announcement

Add `"announce_bgp": true` to an individual static route to originate its exact
prefix through the existing embedded BGP speaker. Omitted or false means no
static BGP announcement. This works in kernel+bgp and bgp-only route modes,
subject to the configured BGP IPv4/IPv6 family flags and next hops. In kernel-only
mode the flag has no effect. Even in bgp-only mode the policy manager installs
the static route in the local kernel first.

The static prefix is desired only after its kernel route was verified or
installed. If repair fails it is withdrawn (unless DNS independently owns the
same prefix); after recovery it is announced again. DNS snapshot reloads
preserve static intent and speaker reconfiguration republishes it. Multiple
static routes for the same prefix produce one BGP announcement when any
opted-in route is ready. Turning off the flag in the web UI withdraws the
static intent without deleting the kernel route (file mode requires restart). Be careful when opting in
default routes or private networks: verify peer export policy and next hops.

## SQLite and web administration

By default, the Routing tab (`/routing`) uses the existing SQLite database.
The `policy_entries` table is created automatically. Empty databases do not
install any policy routes or rules. Use the tab to add, edit, enable, disable
or delete routes and rules, including the per-route Announce BGP checkbox.
JSON import appends a validated configuration atomically. Duplicate enabled
routes or rule priorities reject the whole transaction. Changes are applied
by the policy worker without restarting DNS; refresh the page for status.
The Reconcile now button requests an immediate worker pass (coalesced).

The legacy `-policy-config` flag remains supported as an explicit read-only
file mode; remove it from ExecStart to switch to SQLite, then import the JSON
in the Routing tab. It is not automatically merged with SQLite entries.

SQLite edits retire superseded objects in a durable cleanup journal. Only
matching protocol-196 kernel objects are removed; identical foreign rules
reused during migration are not deleted. Failed cleanup is retried and visible
as retired entries. Neither mode deletes configured routes on process shutdown.
Keep the admin listener restricted to trusted administrators; it can change
host routing, including default routes and BGP advertisements.

Dynamic DNS routes use reserved protocol 197 and exclusive RouteAdd. Policy routes tagged 196 are excluded from all DNS-route table snapshots, including per-domain overrides. Additional DNS route tables mirror only protocol-197 routes to BGP; static BGP remains independently controlled by announce_bgp. Static gateway/default routes may coexist with more-specific DNS routes in the same table, but avoid exact-prefix collisions.
