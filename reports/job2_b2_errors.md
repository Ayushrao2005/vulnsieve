# Why B2b is wrong (DEV only, hand-written)

This file is written by hand; it is not generated. The mistakes, their seeded sample and the automatic tags
are in [`JOB2_BASELINES.md`](JOB2_BASELINES.md) ("Error analysis"). Here we read the evidence and explain the
cause. **DEV only:** we never look at TEST mistakes, so this analysis cannot leak into a method.

B2b = text search over every package in the linux build that imports the vulnerable package (the project's
own code and its dependencies, not the vulnerable package itself). A function counts when `pkg.F(` appears;
a method `T.M` counts when `.M(` appears in a file that imports the package.

On DEV, B2b makes **13 false alarms and 5 misses** (out of 386 pairs; 65 truly `called`).

## False alarms (13): mostly "the call exists, but nothing reaches it"

For 12 of the 13, **B3 (the type checker) confirms a real, direct call** to a vulnerable function somewhere in
the build. All 13 matches are in **dependency code** (the Go module cache), none in the project's own code.
So the text search did find real calls. What it cannot see is whether the project ever runs the dependency
function that contains the call. govulncheck builds a call graph from the project's entry points and finds
no path. Examples:

| Pair (DEV) | The call B2b/B3 found | Why govulncheck says "not reachable" (our reading) |
|---|---|---|
| gorse, rapidloop/pgmetrics, temporalio/sdk-go: GO-2026-5026 (x/net idna) | `idna.ToASCII(host)` inside x/net's `http/httpguts` / `http2` | These helper packages are in the build, but the functions that call `ToASCII` are not reached from the project's code. |
| qor/qor: GO-2025-3595 (x/net/html) | `tokenizer.Next()` in bluemonday's `sanitize.go` | qor imports bluemonday, but govulncheck finds no path from qor's exported functions to the sanitizer. |
| temporalio/sdk-go: GO-2023-2153 (grpc server) | `transport.NewServerTransport(...)` in grpc's `server.go` | The SDK is a gRPC **client**. The grpc server code is compiled in, but never called. |
| mudler/edgevpn: GO-2025-4017 (quic-go) | `tr.Dial(...)` in libp2p's QUIC transport | libp2p is in the build, but this transport's dial path is not reached from edgevpn. |

The 13th (temporalio/sdk-go, GO-2026-6443) is a **method-name match on an interface call**:
`st.HandleStreams(...)` in grpc's `server.go`, where `st` is the `ServerTransport` interface. The text search
assumes it is the vulnerable `http2Server.HandleStreams`. B3 does not resolve interface calls, so it finds
nothing, and govulncheck says it is unreachable anyway (the SDK runs no gRPC server).

A note on the evidence text: for GO-2026-5026 the evidence names `Profile.ToASCII`, but the same line also
matches the vulnerable **function** `idna.ToASCII`. B2 keeps only one symbol per line (the first in the list).
This changes the evidence text only, never the prediction.

**The surprise:** we expected common method names (`Read`, `Close`, `String`) to cause most false alarms. On DEV
they cause almost none. The main cause is **missing reachability**: a call that exists in a dependency is not
a call the project makes. The label-noise caveat also applies: in a few of these pairs govulncheck itself
could be wrong, but we did not check any of them by hand.

## Misses (5): calls hidden behind an interface or a function value

In all 5, B3 misses the pair too. The govulncheck trace (in `JOB2_BASELINES.md`) shows why:

| Pair (DEV) | How the vulnerable code is reached |
|---|---|
| redis-operator, GO-2026-4918 (x/net http2) | `net/http.(*Transport).roundTrip` → http2 `(*Transport).RoundTrip`: the standard library calls x/net through a `RoundTripper` registered at runtime. No file imports x/net/http2 *and* calls `RoundTrip` on it directly. |
| redis-operator, GO-2026-6610 (x/net http2) | `configureTransports$1` (a closure, i.e. a function value) → client connection pool → `NewClientConn`. All of these calls are inside x/net/http2 itself. |
| shadowsocks/v2ray-plugin, GO-2022-0233 (go-proxyproto) | `keepAccepting` calls `Accept()` on a `net.Listener` interface. The proxyproto listener is the value behind the interface. |
| ClickHouse/clickhouse-go, GO-2026-6888 (brotli) | `json.Decoder.Decode` calls `Error()` on an `error` interface, assumed to be brotli's `decodeError`. (Probably a govulncheck over-approximation, like spot-check pair 2.) |
| gorse, GO-2026-4985 (otel otlptracehttp) | `Exporter.ExportSpans` calls `UploadTraces` on its `Client` interface. |

**Lesson for the agent (Phase 3+):** text search finds calls but not reachability. Those false alarms need the
agent to follow callers back to the project's entry points. The misses need it to follow interface values and
function values to their concrete types, which plain text search (and B3) cannot do.
