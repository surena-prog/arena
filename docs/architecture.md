# Architecture and implementation boundaries

## Goals

A small, composable Go core for an Iran-focused application. Keep protocol
parsing and byte transformations independent of OS drivers, privilege management,
UI and proxy backends. Build the DPI engine first. Reuse xray/sing-box through an
explicit orchestration boundary; do not implement VLESS/Reality crypto here.

This is an incremental prototype, not the finished product. No ISP success claims or
"Iran-tuned" constants can be justified from local tests alone.

## Stream path (implemented)

1. Accept a fixed-upstream relay or SOCKS5 CONNECT session. SOCKS negotiation
   and dialing share a ten-second deadline. IPv4, IPv6 and ASCII domain requests
   are supported; BIND and UDP ASSOCIATE return reply code 7. Exactly-sized reads
   avoid consuming pipelined application bytes. Optional RFC 1929 credentials
   are compared via constant-size hashes; enabling auth never permits no-auth
   downgrade. Non-loopback SOCKS requires both explicit opt-in and auth.
2. Dial the target directly or through an already-running SOCKS5 backend. Direct
   mode resolves once using Go's system resolver, checks for a self-listener loop
   and dials an IP literal. Backend mode sends destination names to the backend
   without local target resolution and never retries directly on failure. The
   backend's own endpoint may still require local DNS. No DoH or DNS leak
   prevention for traffic outside this proxy is provided.
3. Accumulate at most 65,535 initial bytes with a five-second absolute first-flight
   deadline. Start the reverse pump immediately for server-first protocols.
4. Inspect HTTP/1.x headers or a complete ClientHello in a single TLS record.
   Every nested TLS vector is bounds-checked before slicing. TLS handshake records
   above 16,384 bytes are rejected. No decrypted data or session keys are needed.
5. Select the first matching profile. Host exclusions win within each profile;
   plain host patterns include subdomains at label boundaries, `*.example.com`
   requires a subdomain, and one terminal dot is ignored. CIDRs match the actual
   remote IP after direct dial. In backend mode only a target IP literal is
   known: never use the backend socket's RemoteAddr as the destination IP. For
   named targets the backend does not report a trustworthy resolved IP. Parsed
   SNI/HTTP Host takes precedence over the requested hostname; if absent, the
   requested domain is used as policy metadata (it is not an authentication
   guarantee). Missing IP metadata cannot satisfy family/CIDR
   restrictions. Both family booleans false means unrestricted. With any explicit
   port filter, TCP can match only TCP ports and UDP only UDP ports. An entirely
   empty port filter is unrestricted. An unmatched connection passes unchanged.
6. Build an owned transformation plan before sending any bytes. HTTP changes are
   length-preserving and confined to the parsed Host header/authority. Request
   bodies and other headers are untouched. `dom_case` is opt-in; Host field-name
   case is the only default HTTP rewrite.
7. `split` makes two ordered writes at a byte offset. The OS may combine them.
   `tlsrec` creates two valid TLS handshake records while preserving the complete
   handshake byte sequence, the record version and any trailing data. Reframing
   does not change TLS transcript hashes. Servers/middleboxes may still reject
   fragmented records, so interoperability and bypass must be measured separately.
8. Unsupported, malformed, oversized or timed-out inspection falls back to the
   exact original bytes. Missing named markers also pass unchanged. This is a
   connectivity-first **fail-open transformation policy**, not a privacy firewall.
   A failed write after any bytes have been sent closes the connection: never
   replay the original or retry a non-idempotent application request.
9. Relay bidirectionally with 32 KiB directional buffers, refreshed two-minute
   I/O deadlines and TCP half-close. Maximum 128 simultaneous connections;
   excess accepted connections are closed, not queued without bounds. Each
   active connection uses a bounded number of goroutines and bounded buffering.
   Cancellation closes active sockets and waits for workers. Ctrl-C/SIGTERM are
   handled by the CLI.

Configuration is immutable while a server is running. `Load` limits JSON to 1 MiB,
rejects unknown fields/trailing JSON, checks schema version, unique profile names,
port ranges, CIDRs and supported transformations. Config version 1 only advertises
implemented stream knobs. Native-driver or WARP settings are not silently ignored.

Strategy syntax is deliberately a subset, not a compatible Shroudly parser:
`split(sni+1),http_case`, `tlsrec(sni_mid)` or `split(3),dom_case`.
Positions: `abs`, `sni`, `sni_mid`, `sni_end`, `host`. For HTTP, the SNI positions
refer to Host authority bytes (including an optional port); `host` is the header
name. For TLS, `host` has no marker. Only one fragment operation is accepted;
ordered operation pipelines, chop, OOB, fake and disorder are not stream options.

### Known protocol limits

- No QUIC decryption, UDP relay, IP fragmentation/reassembly, ECH inner SNI or
  multi-record ClientHello reassembly. Unknown protocols pass through.
- TLS extension values not needed for SNI are opaque, not a full TLS validator.
- HTTP supports common uppercase request methods and HTTP/1.0 or HTTP/1.1 only.
  Ambiguous duplicate Host fields and obsolete folded headers pass through
  unmodified rather than being rewritten. This is not an HTTP security gateway.
- No public-suffix database/SLD heuristics, IDNA conversion, live config reload,
  transparent redirection or per-app routing.
- Only the first client flight is inspected. Later keep-alive HTTP requests and
  TLS renegotiation are not rewritten.
- The relay does not terminate TLS, provide anonymity, bypass IP blocking, or
  protect traffic from a compromised proxy/backend.

## SOCKS transport security and scope

`core/socks5` is independent of DPI parsing and the listener. `Request` handles
inbound negotiation only; the caller supplies deadlines and sends success only
once outbound dial succeeds. `Dialer` implements `DialContext`, preserves the
returned TCP connection's half-close support, clears handshake deadlines after
success, and synchronises cancellation callbacks before returning ownership.
A rejected negotiation or interrupted dial closes the partial connection. No
backend error triggers direct routing, even for loopback/private targets.

`relay.Server` uses the same application transformation and pumps for both
frontends. Its backend dialer is copied per server and its `Forward` dialer is
replaced with the listener-loop guard. No user destination/credentials are
logged. The CLI accepts credentials only through opt-in environment variables,
not password flags or config JSON. RFC 1929 is cleartext, not transport security;
this is intended for local use. No brute-force rate limiter is provided beyond
connection/deadline limits: do not publish this listener as an Internet service.

Local self-listener checks include resolved addresses in direct mode and the
backend endpoint, as well as obvious literal/localhost targets in backend mode.
Wildcard listeners compare against local interface addresses too. Backend-side
DNS aliases, multi-hop proxy cycles and routing/NAT rewrites cannot be fully
verified without control over the entire route. These checks are loop prevention,
not an egress ACL: private networks remain reachable by authorised clients.

**DPI layering:** the engine transforms the application's inner TCP byte stream.
When chained to xray/sing-box, that backend encapsulates/encrypts those bytes.
This does not fragment or desynchronise the backend's outer TLS/Reality/transport
handshake. Doing that needs explicit backend hooks or native packet interception.
Do not advertise a running SOCKS chain as implemented native DPI desync.

## Managed backend path (implemented)

`core/backend` runs a trusted, explicitly named xray/sing-box executable without
shell/PATH lookup. It checks version and native config before invoking the shared
relay frontend, probes authenticated SOCKS readiness without target CONNECT,
and couples frontend cancellation to backend exit. A capped version-output parser
and discarded native stdout/stderr avoid unbounded capture and accidental log
forwarding. Private config snapshots are removed after reaping on orderly shutdown.
No automatic restarts or direct fallback occur. Real native binaries are not
bundled, downloaded or tested by the local fake-backend integration suite.

See [backend.md](backend.md) for commands, trust boundaries, endpoint bind races,
relative assets, cleanup, OS limitations and validation details.

## Packet path (offline library)

`core/packet` accepts complete unfragmented IPv4 or IPv6 TCP data packets. IPv4
options are retained; IPv6 extension headers, SYN/FIN/RST/URG and TCP MD5/AO are
explicitly rejected. Splitting updates lengths, sequence numbers (including wrap),
IPv4 ID, PSH placement and IP/TCP checksums; input buffers are not changed.

`Decoy` copies header metadata and a caller-supplied bounded payload, reduces TTL
or hop limit, then intentionally invalidates TCP checksum. It never opens a raw
socket. The actual injector **must prevent checksum offload from repairing it**.
A low TTL by itself is not safe: routes change and decoy bytes may reach a real
server. Neither sequence-overlap/PAWS fooling nor heuristic RST dropping is shipped.
No connection table, delivery verdict loop or retransmission policy exists yet.

`core/platform.Adapter` is the boundary for future interception. `Open` always
returns `ErrUnavailable`, even on a cross-built binary. A real adapter must specify
buffer lifetimes, direction, metadata, cancellation, replacement/injection
semantics, queue fail mode, loop prevention and checksum offload handling.

## Next increments (not implemented)

1. **Native adapter:** Linux NFQueue + controlled raw injection with explicit
   firewall rules/mark ownership and integration tests; Windows WinDivert with
   equivalent metadata/offload tests; Android VpnService integration through the
   host app and a maintained userspace TCP/IP component. A TUN fd alone is not a
   TCP stack. Never equate these three APIs.
2. **Desync runtime:** bounded connection state, retransmission-aware decisions,
   conservative decoys, optional raw packet disorder and explicit capabilities.
   Do not infer success from receipt of arbitrary bytes or swallow legitimate RSTs.
3. **Backend configuration generation and real-release integration testing:**
   process orchestration with caller-provided native JSON is now implemented in
   `core/backend` (see [backend.md](backend.md)). Future work includes validated
   node-to-native-config generation, release compatibility tests, Windows Job
   Objects and host-app integration. No unaudited VLESS/Trojan/Reality crypto.
4. **Optional DNS/WARP/QUIC:** isolated integrations, never enabled merely by a
   placeholder config flag. WARP is a WireGuard integration, not an endpoint string.
5. **Field probing:** opt-in checks on networks the operator is authorised to test,
   baseline vs strategy trials, authenticated TLS verification, reproducible
   success criteria, bounded retries and expiring per-network results. No replay
   of user application requests. Measure latency, throughput, CPU and allocations.

## Validation

All tests run against local data or loopback sockets. Included tests cover:
policy exclusions/family/transport selection; strict config errors; offset parser
errors; captured Go TLS ClientHellos and every truncated prefix; unchanged TLS
handshake/tail bytes after reframing; Host/body isolation; short writes; odd-length
checksum vectors; IPv4/IPv6 sequence wrap and invalid decoy checksums; fail-open
relay behaviour; TCP half-close; active cancellation; and a real TLS handshake
with upstream observation proving the first record was actually fragmented
through both fixed-upstream and SOCKS5 paths. SOCKS tests additionally cover
wire address vectors, truncated/authenticated requests, downgrade rejection,
pipelined data, local auth, remote target name forwarding, chained policy IP
metadata, no direct fallback, self-target rejection, handshake timeout,
connection limits, cancellation and unsafe non-loopback listener rejection.
Managed-backend tests spawn a fake native child to exercise both command
templates, snapshots/permissions, auth readiness, bounded command output, timeout,
forced stop, concurrent Close, native output suppression, process failure, coupled
frontend shutdown and an end-to-end managed SOCKS echo session.

Fuzz targets exercise nested parser bounds, transformation, packet builders and
SOCKS wire negotiation.
Race tests and cross-compilation are complementary checks, not evidence of native
OS interception or Iran network bypass. CI is supplied; remote CI results must be
checked separately from local test results.

## Design references and licensing

- https://github.com/bol-van/zapret2 — packet verdicts, desync techniques,
  checksums, platform constraints and strategy exploration.
- https://github.com/umutxyp/Shroudly — stream-vs-raw distinction, Host case,
  split markers and TLS record reframing.
- https://github.com/yonggekkk/Cloudflare-vless-trojan — future proxy deployment
  reference only; no Worker/server code included.
- https://github.com/ZarpVPN/Zarp-Android — user-supplied Android/WARP reference
  for a future integration; no implementation imported or audited here.

The current implementation is newly written; these repositories are not vendored,
linked or bundled. Do not assume their licenses permit arbitrary code fusion:
any future import must pin a revision, audit its license and retain required
notices/source obligations. No project-wide distribution license is selected by
this scaffold; the repository owner should make that choice before distribution.
