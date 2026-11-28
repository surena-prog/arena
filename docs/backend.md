# Managed xray / sing-box backends

## Scope

The transport adapter can already connect to an external SOCKS5 endpoint using
`-via`. Managed mode additionally owns one explicitly configured **foreground**
backend process. It does not implement node protocols, automatically download or
upgrade software, select a proxy node, or generate native node configurations.
Use a verified executable you trust; invoking it with `version` or `check` is
still arbitrary code execution with Zed's privileges. This is not a sandbox.

Only strict JSON objects up to 4 MiB are accepted as native configs. JSONC,
multiple config files/directories, stdin configs and arbitrary additional CLI
arguments are not supported. A backend's own validator, not a homemade partial
schema, decides whether the native configuration is valid. Unknown Zed JSON
fields remain rejected separately by `zed check`.

## CLI

Build Zed and install a backend separately. For example, with xray installed at
`/opt/xray/xray`:

```sh
./bin/zed socks -listen 127.0.0.1:1080 \
  -backend xray -backend-bin /opt/xray/xray \
  -backend-config examples/xray-socks-direct.json \
  -via 127.0.0.1:1081
```

Or, with sing-box installed at `/opt/sing-box/sing-box`:

```sh
./bin/zed socks -listen 127.0.0.1:1080 \
  -backend sing-box -backend-bin /opt/sing-box/sing-box \
  -backend-config examples/sing-box-socks-direct.json \
  -via 127.0.0.1:1081
```

The examples are minimal **SOCKS-to-direct** configs, not VLESS/Trojan/Reality or
WARP setups. They contain no credentials and do not by themselves add a remote
proxy or anti-censorship tunnel. Real backend versions must validate them before
use; these sample schemas have not been tested against real installed releases
in this environment.

The same managed flags work with `relay -upstream host:port`. `-config` always
means Zed's stream-engine config; `-backend-config` means the native backend's
separate configuration. On Windows use the absolute `.exe` path and appropriate
shell line-continuation syntax.

A managed `-via` must be a loopback **IP literal**, e.g. `127.0.0.1:1081` or
`[::1]:1081`, not `localhost`, a wildcard, or a remote address. It must match a
SOCKS inbound in the native file. When that inbound requires authentication,
set `ZED_BACKEND_USER` / `ZED_BACKEND_PASSWORD` securely and add `-via-auth`.
Frontend authentication uses different `ZED_SOCKS_*` variables and `-auth`.
Missing flags, incomplete credentials and invalid paths are errors, not reasons
to silently select direct mode.

## Command contracts

| Backend | Version | Native validation | Foreground run |
| --- | --- | --- | --- |
| xray | `version` | `run -test -config SNAPSHOT` | `run -config SNAPSHOT` |
| sing-box | `version` | `check -c SNAPSHOT` | `run -c SNAPSHOT` |

The first output line must identify `Xray VERSION` or `sing-box version VERSION`
with a bounded numeric three-component version token (optional prerelease/build
suffix). This is identity/format checking, **not** a compatibility or integrity
attestation and not a minimum-version security policy. Pin and update backend
releases through your own trusted packaging process.

## Startup and shutdown

1. Validate an absolute executable path, regular file metadata, loopback endpoint
   and credentials. No shell or PATH search is involved. Executable symlinks are
   resolved; untrusted same-user file replacements are outside the threat model.
2. Read the native JSON once into a bounded buffer. Write a main-file snapshot in
   a temporary directory (`0700` directory, `0600` file on Unix). Use the **same
   snapshot** for validation and execution, so editing the source after validation
   does not change this run. Windows uses inherited user-temp ACLs; Go file modes
   alone are not a Windows ACL hardening mechanism. Secure that temp location.
3. Execute version/config checks under a default five-second per-command timeout.
   The entire startup, including those checks and readiness, has a 15-second
   budget. Public errors disclose phase/status only, not native diagnostic output,
   credentials, full argv or config content.
4. Refuse a preoccupied backend endpoint by briefly binding and releasing it.
   Start one child and monitor it with `Wait`; no process-name matching or killing
   of an externally running backend is attempted.
5. Retry a bounded SOCKS method/authentication probe (250 ms per attempt, 50 ms
   retry tick) within the remaining startup budget. The probe closes **before
   CONNECT**: it makes no target DNS query or external connectivity test. It proves
   only that a SOCKS endpoint speaks the selected method and accepts credentials,
   not that the proxy node/Internet works, nor that DPI bypass succeeds.
6. Begin accepting frontend requests only after successful readiness. The CLI
   reserves its frontend TCP listener first to detect endpoint collisions, so TCP
   handshakes can queue while starting, but no SOCKS/application requests are
   processed until readiness. Startup failure closes that listener.
7. Any backend exit, including status zero, cancels the managed frontend and its
   active connections. Return an error. There is no restart, request replay, or
   direct fallback. This monitors process exit, not continuous listener/node
   health while the process remains alive.
8. On frontend failure or parent-context cancellation, terminate and reap the
   owned backend. Unix uses its own process group, SIGTERM then SIGKILL after a
   default two-second grace; Windows currently terminates the direct process
   immediately (no graceful console signal or Job Object tree support). Delete
   the snapshot after process exit. Concurrent `Close` calls are safe. Cleanup
   failures are reported without revealing private paths.

Library callers may customise timeouts using `backend.Options`; they must call
`Process.Close` or cancel the lifetime context and join `Wait`. `backend.Run`
couples this lifecycle to a callback that **must return when cancelled**.

## Security and operational limits

- A bind-release-probe sequence has a local race: another process can take the
  port before the child binds it. SOCKS readiness cannot cryptographically prove
  socket ownership. Use a dedicated private endpoint and don't run alongside
  untrusted same-user processes. Readiness is not an egress/authentication policy.
- Native configs are trusted and are **not rewritten**. They may expose additional
  listeners, enable UDP or file logging, change routes/DNS, load other assets,
  or contact outside services at startup. A loopback `-via` does not constrain
  what else the native config does. Review it and apply least privileges/firewall.
- Only the main JSON is snapshotted. Relative assets resolve using the directory
  of the supplied native config as the subprocess working directory. Referenced
  files and environment-provided assets are neither copied nor made immutable.
- stdout/stderr are discarded; only up to 4 KiB of version stdout is inspected.
  Backend-configured **file** logs are not redacted or disabled by the manager.
  Run a failed native check privately for diagnostics; it may print secrets.
- Zed's own `ZED_SOCKS_*` / `ZED_BACKEND_*` credentials are removed from the child
  environment. Other environment variables are inherited for legitimate native
  asset discovery. Environment variables and files still require normal OS
  access controls. Keep real native configs/keys outside Git. Common root config
  filenames are ignored, but `.gitignore` is not a data-loss prevention tool.
- Snapshot removal is ordinary deletion, not guaranteed secure erasure. It is
  guaranteed only for tested orderly paths; a hard crash, power loss or SIGKILL
  of Zed can leave snapshots or orphan children. Use an OS service/container
  manager for parent-death cleanup. No daemonisation/background wrappers are
  supported; Windows descendant processes are not supervised with Job Objects.
- Android cross-compilation does not establish permission to execute a child
  binary from an Android app. Host-app packaging, OS restrictions and VpnService
  lifecycle integration remain separate work. There is still no native DPI
  packet driver for Linux/Windows/Android in this increment.
- The DPI engine operates on the **inner application stream**. Managed process
  support does not fragment xray/sing-box's outer TLS/Reality handshake.

## Tests and current evidence

`go test -race ./...` spawns the test executable as a fake native backend, testing
both command templates without downloading third-party software. It exercises
version rejection/output caps, validation failure, timeouts, endpoint collision,
authenticated readiness, snapshot identity/permissions/cleanup, environment
filtering, forced termination, concurrent Close, cancellation, unexpected exits,
frontend failure, and a managed SOCKS echo session followed by backend death.
The ordinary relay tests separately validate real TLS with certificate checks.

Local fake-backend tests and Windows/Android cross-builds are not real-release
integration tests or Iran network measurements. Actual installed backend
versions, target-OS runtime and network compatibility must still be tested.
