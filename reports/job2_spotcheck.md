# Job 2 label spot-check (manual)

This file is written by hand; it is not generated. The 10 pairs were picked by
`python -m vulnsieve.job2.spotcheck` (seed 42, 5 `called` + 5 `imported_only`, scoreable pairs, one per repo where
possible); their traces and links are in [`job2_spotcheck_sample.md`](job2_spotcheck_sample.md).

- **First pass:** done while building Phase 1, reading the source at the exact commit / module version
  (local clone + Go module cache). **Not yet verified by a human.**
- **Second pass:** Ayush re-checks the 3 guided pairs at the end of this file.
  - **Pair A: human-verified.** Ayush checked it by hand on GitHub on 2026-12-11; all 5 steps matched.
  - Pair B and Pair C: not yet verified by a human.

## What we looked at

- **called:** follow every frame of every trace govulncheck saved for the pair (not only the shortest). For each
  step: does the call really exist at that line? Is it a direct call, or an interface / function-value call (where
  the static analysis has to guess which function runs)? Is the entry point real program code?
- **imported_only:** list the advisory's vulnerable symbols *for this module* (Phase 0 `symbols.jsonl`), find which
  packages in the linux build import the vulnerable package (`go list -deps` with the same safe settings), and read
  how those packages use it. Look for calls through interfaces, function values, tables or reflection.

"Agree" means the label matches what really happens in the analysed build (linux/amd64, `CGO_ENABLED=0`).

## Results

| # | Label | Pair | Verdict | Short reason |
|---|---|---|---|---|
| 1 | called | chaisql/chai, GO-2026-6865 (klauspost/compress) | **agree*** | Real path: pebble compaction → `sstable.encodeZstd` → `zstd.EncodeAll` → `huff0.Compress*`. *Only because `CGO_ENABLED=0`: pebble uses klauspost in `compression_nocgo.go`, and DataDog/zstd (cgo) otherwise. The *shortest* trace is false (see below). |
| 2 | called | kevwan/go-stash, GO-2026-6865 (klauspost/compress) | **unclear** | Both saved traces are false: `fmt.newPrinter` → `sync.(*Pool).Get` → zstd's pool `New`. A real path very likely exists (Kafka consumer → kafka-go zstd codec → `zstd.NewReader`, codec chosen at runtime through an interface), but govulncheck does not show it. Label probably right, evidence wrong. |
| 3 | called | mudler/edgevpn, GO-2026-6883 (echo) | **agree (human-verified)** | Direct call `ec.Start(l)` at `api/api.go:340`; `api.API` is started from the CLI. |
| 4 | called | temporalio/sdk-go, GO-2024-2611 (protobuf) | **agree** | Direct call `c.protoUnmarshalOptions.Unmarshal(...)` at `converter/proto_json_payload_converter.go:175`; this converter is part of the SDK's default data converter. |
| 5 | called | argoproj-labs/argocd-autopilot, GO-2024-3250 (golang-jwt) | **disagree** | Both traces need impossible dispatch: (a) `root.Execute()` runs the whole argo-cd CLI, but the args are fixed to `login`, which calls only `ParseUnverified` (not vulnerable); the trace goes through `proj role create-token` instead. (b) `fs.ReadFile` → `io.ReadAll` → `io.Reader.Read` is assumed to reach argo-cd's websocket terminal session → `jwt.ParseWithClaims`. Sound for static analysis, very likely a false positive in practice. |
| 6 | imported_only | botlabs-gg/yagpdb, GO-2026-6355 (x/crypto/ssh) | **agree** | Only importer `viant/toolbox/cred` builds an `ssh.ClientConfig` (`Password`, `PublicKeys`, `ParsePrivateKey`); none of `Dial`, `NewClientConn`, `NewServerConn`, … |
| 7 | imported_only | chaisql/chai, GO-2026-5970 (x/text norm) | **agree (close call)** | `x/text/cases` does call the vulnerable `norm.NFD.Properties`, but only inside the Greek (`elUpper`) and Lithuanian (`ltLower`) casers, chosen from a table by language. The only user, sentry-go `internal/ratelimit`, calls `cases.Title(language.English)`. |
| 8 | imported_only | google/cadvisor, GO-2023-2153 (grpc) | **agree** | The vulnerable symbols are server-side (`NewServer`, `Server.Serve`, …). cadvisor uses gRPC only as a client (to containerd); there is no `grpc.NewServer(` anywhere in the repo, `third_party/` included. |
| 9 | imported_only | darkweak/souin, GO-2026-6610 (x/net/http2) | **agree** | For module x/net the vulnerable symbols are the HTTP/2 *client transport* (`Transport.RoundTrip`, …). The only importer of x/net/http2 is grpc's `internal/transport` (v1.53.0), which uses http2 framing, not the client `Transport`. |
| 10 | imported_only | davyxu/tabtoy, GO-2026-5027 (x/net/html) | **agree** | Only importer `x/net/html/charset` uses `html.NewTokenizer` (charset.go:140), not the vulnerable `Parse*` functions. |

**Summary: 8 agree (one of them true only because of `CGO_ENABLED=0`), 1 unclear, 1 disagree.**
All 5 `imported_only` labels held up. The problems are on the `called` side, which is where static analysis
over-approximates.

## What we learned

1. **The displayed trace can be wrong even when the label is right.** For 3 of the 5 `called` pairs (#1, #2, #5),
   the shortest trace goes through a step that cannot happen at runtime:
   - `sync.Pool` stores its `New` as a function value, and the analysis cannot tell pools apart, so "any
     `pool.Get()` may run zstd's `New`".
   - an `io.Reader` interface call is assumed to reach an unrelated `Read`;
   - cobra runs a subcommand chosen by runtime arguments.

   govulncheck keeps **one shortest trace per vulnerable symbol**, so a false short path can hide a true longer one
   (#2). **For Phase 2+:** when we compare the agent's call path with govulncheck's, a mismatch is not automatically
   the agent's fault. We should not score "same path as govulncheck" strictly.
2. **`called` labels lean towards false positives** (#5, maybe #2). This is expected from a sound-ish static
   analysis: it reports anything that *might* be reachable.
3. **Labels depend on the build configuration** (#1): with cgo on, pebble would use a different zstd library.
   Our labels describe the `CGO_ENABLED=0`, linux/amd64 build.
4. 10 pairs is a small sample. These are observations, not error rates.

---

## Guide: verify 3 pairs yourself on GitHub

Each step has a direct link to the exact commit or version we scanned. Open the link, read the highlighted line,
and tick the box.

### Pair A: `called`, edgevpn calls a vulnerable echo function (2-frame trace)

Advisory: [GO-2026-6883](https://pkg.go.dev/vuln/GO-2026-6883), module `github.com/labstack/echo/v4`.
Repo: mudler/edgevpn, tag v0.24.6, commit `3cdf2c6d0a020641e74d34ca885b576f3747438d`.

**Status: human-verified.** Ayush checked this pair by hand on GitHub on 2026-12-11. All 5 steps matched.

1. **Is the module version vulnerable?** Open
   [go.mod line 15](https://github.com/mudler/edgevpn/blob/3cdf2c6d0a020641e74d34ca885b576f3747438d/go.mod#L15):
   it says `github.com/labstack/echo/v4 v4.10.2`. On the advisory page, the fix is in v4.16.0, and v4.10.2 is older. ☐
2. **Is `(*Echo).Start` in the advisory's symbol list?** On the advisory page, look under "Affected symbols" for
   `Echo.Start`. ☐
3. **The vulnerable function (trace frame 0):** open
   [echo.go line 671 at v4.10.2](https://github.com/labstack/echo/blob/v4.10.2/echo.go#L671).
   You should see `func (e *Echo) Start(address string) error {`. ☐
4. **The call in edgevpn (frame 1):** open
   [api/api.go line 340](https://github.com/mudler/edgevpn/blob/3cdf2c6d0a020641e74d34ca885b576f3747438d/api/api.go#L340).
   You should see `if err := ec.Start(l); ...`, where `ec` is the echo server created above in the same
   function `API`. It's a plain direct call, no interface. ☐
5. **Is `API` really used?** Open
   [cmd/main.go line 218](https://github.com/mudler/edgevpn/blob/3cdf2c6d0a020641e74d34ca885b576f3747438d/cmd/main.go#L218):
   `go api.API(ctx, c.String("api-listen"), ...)`. So the program starts the API server. ☐

Expected conclusion: **called is correct.** (Confirmed by Ayush, 2026-12-11.)

### Pair B: `called`, temporal SDK calls vulnerable protojson (2-frame trace)

Advisory: [GO-2024-2611](https://pkg.go.dev/vuln/GO-2024-2611), module `google.golang.org/protobuf`.
Repo: temporalio/sdk-go, tag v1.25.1, commit `f5764250e7e506ea915f6dd324828e233fd2c57e`.

1. Open [go.mod line 20](https://github.com/temporalio/sdk-go/blob/f5764250e7e506ea915f6dd324828e233fd2c57e/go.mod#L20):
   `google.golang.org/protobuf v1.31.0`. The advisory says the fix is in v1.33.0. ☐
2. **Frame 0:** `google.golang.org/protobuf` lives on GitHub as `protocolbuffers/protobuf-go`. Open
   [encoding/protojson/decode.go line 57 at v1.31.0](https://github.com/protocolbuffers/protobuf-go/blob/v1.31.0/encoding/protojson/decode.go#L57):
   `func (o UnmarshalOptions) Unmarshal(b []byte, m proto.Message) error {`. ☐
3. **Frame 1:** open
   [converter/proto_json_payload_converter.go line 175](https://github.com/temporalio/sdk-go/blob/f5764250e7e506ea915f6dd324828e233fd2c57e/converter/proto_json_payload_converter.go#L175):
   `err = c.protoUnmarshalOptions.Unmarshal(payload.GetData(), protoMessage)`. The field `protoUnmarshalOptions`
   has type `protojson.UnmarshalOptions`, so this is a direct call. ☐
4. This is inside the exported method `FromPayload`. For a non-main package, govulncheck treats exported functions
   as entry points ("anyone using the SDK could call this"). ☐

Expected conclusion: **called is correct** (reachable through the SDK's public API).

### Pair C: `imported_only`, tabtoy imports x/net/html but never parses HTML

Advisory: [GO-2026-5027](https://pkg.go.dev/vuln/GO-2026-5027), module `golang.org/x/net`.
Vulnerable symbols (from our DB snapshot): `html.Parse`, `html.ParseFragment`, `html.ParseFragmentWithOptions`,
`html.ParseWithOptions` (plus internal `parser.parse`).
Repo: davyxu/tabtoy, tag 3.1.4, commit `0fbde52cba30f8f9705515cd891b89dbf050cdde`.

1. Open [go.mod line 15](https://github.com/davyxu/tabtoy/blob/0fbde52cba30f8f9705515cd891b89dbf050cdde/go.mod#L15):
   `golang.org/x/net v0.0.0-20210614182718-04defd469f4e`, a 2021 snapshot, which is vulnerable. ☐
2. **Where does x/net enter tabtoy's code?** Open
   [v3/helper/tab_csv.go line 6](https://github.com/davyxu/tabtoy/blob/0fbde52cba30f8f9705515cd891b89dbf050cdde/v3/helper/tab_csv.go#L6)
   (`import "golang.org/x/net/html/charset"`) and
   [line 109](https://github.com/davyxu/tabtoy/blob/0fbde52cba30f8f9705515cd891b89dbf050cdde/v3/helper/tab_csv.go#L109):
   `charset.DetermineEncoding(data, "")`. Note: this is the `charset` package, not `html`. ☐
3. **What does `charset` use from `html`?** Open
   [charset.go at that x/net commit, line 139-142](https://github.com/golang/net/blob/04defd469f4e/html/charset/charset.go#L139-L142):
   `prescan` uses `html.NewTokenizer(...)` and `z.Next()`, a tokenizer, **not** `html.Parse`. Search the page
   (Ctrl+F) for `Parse(`: there is none. ☐
4. **Does tabtoy call `html.Parse` itself?** In a local clone, at that commit:
   `git grep -n "x/net/html\"" 0fbde52cba30` gives no result (tabtoy never imports the `html` package directly).
   GitHub's code search only covers the default branch, not this commit, which is why we use `git grep`. ☐

Expected conclusion: the vulnerable *package* `golang.org/x/net/html` is in the build (because `charset` imports it),
but none of the vulnerable *functions* are called. **imported_only is correct.**

Side note (shows how labels are per advisory): in the same repo, a *different* x/net/html advisory,
[GO-2025-3595](https://pkg.go.dev/vuln/GO-2025-3595), whose vulnerable symbols include the tokenizer's `Next`, is
labelled **called** through exactly this `prescan` → `z.Next()` path.
