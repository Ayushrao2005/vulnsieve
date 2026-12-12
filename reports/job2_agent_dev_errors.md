# Job 2 agent: DEV error analysis (hand-written)

Run `dev-p3-gemini-3.5-flash-lite` (prompt p3, DEV only). Errors are the agent's answers **as given** on the 107 DEV
pairs B1 sends to it (view b). Raw list: `reports/job2_agent_dev_errors.json` (generated). The govulncheck call paths
quoted below come from `datasets/job2/pairs.jsonl` (`traces`). Counts were measured with a short script over the
run's `sessions.jsonl` and the DEV labels. Nothing here was used to change the prompt for this run (p3 is frozen).

## Misses (truth `called`, agent `not_called`): 3 of 65

All three:

- are `golang.org/x/net` advisories, in 2 repos (mudler/edgevpn: 2, OT-CONTAINER-KIT/redis-operator: 1);
- were answered `not_called` with high confidence (0.9, 0.95, 0.99);
- passed every code check of the fail-safe. Every packet item had a reason, and no packet item showed an entry
  point calling a vulnerable symbol directly. The real path only exists through an interface call.

| Advisory | Real path (govulncheck) | What the agent said |
|---|---|---|
| edgevpn GO-2024-2687 | repo `api/client.(*Client).DeleteBucket` -> `io/ioutil.ReadAll` -> `io.ReadAll` -> **`io.Reader.Read`** dispatches to `http2.transportResponseBody.Read` | "no repository entry point leads to ... interface call", given as the reason for every interface item |
| edgevpn GO-2026-6617 | repo `pkg/services.(*proxyService).ServeHTTP` calls **`error.Error`** on an error that is an `http2.headerFieldValueError` (also via `fmt`) | "type never converted to error" |
| redis-operator GO-2026-4918 | repo code -> `net/http.(*Client).send` -> `(*Transport).roundTrip` -> **an `http.RoundTripper` stored by the HTTP/2 setup** -> `http2.(*Transport).RoundTrip` | "RoundTripper ... is not reachable from repository entry points" |

**Category: dispatch through a standard-library interface, where the vulnerable type becomes the interface value
inside the dependency, not in the repository.** The repository never mentions the vulnerable type. The model
looked for a conversion in repo code, found none, and wrote "never converted / not reachable". It did not follow
the standard library's callers (`io.ReadAll`, `fmt`, `net/http`) back to repo code. This is the same blind spot that
makes such paths hard for any syntax-based method.

The fail-safe could not catch it. The reasons are text, and `contradicts_index` only covers direct static calls
from an entry point.

At the DEV operating point under the amended rule (t = 0.01: a `not_called` stands only with confidence above 0.99),
all three become `called` (0 misses). Under the original rule (t = 0.05: confidence above 0.95), the two with
confidence 0.9 and 0.95 become `called`, and the 0.99 one (edgevpn GO-2026-6617) stays missed. Both thresholds
were tuned on these same pairs.

## False alarms (truth `imported_only`, agent `called`): 10 of 42

- **9 of 10 have an evidence chain that fails the code check:**
  - a link that does not exist in the build (6; for example a handler "calling" `httpguts.PunycodeHostPort`, or
    `ClientConn.Close` "calling" connection set-up code);
  - a first step that is not an entry point of the repository (2; the chain starts inside a dependency's generated
    gRPC code or in `quic-go/http3.init`);
  - a last step that is not a vulnerable symbol (1; it ends at `http2.(*ClientConn).Close`);
  - a function that is not in the build (1).

  (Some chains have more than one problem.) The model wrote a plausible story of how the code *could* reach the
  symbol, not a path it had checked with the tools.
- **1 of 10 has a chain that passes our check** (temporalio/sdk-go GO-2026-5970: a chain of package `init`
  functions down to `idna.validateAndMap` -> `norm.Form.Bytes`), but govulncheck labels the pair `imported_only`.
  Our index records facts more permissively than govulncheck's call graph. So **a valid chain is evidence, not
  proof**: the chain check is not the ground truth.
- All 10 are in 3 repos: gorse-io/gorse 3, mudler/edgevpn 3, temporalio/sdk-go 4. By module: `golang.org/x/net` 4,
  `golang.org/x/text` 2, `google.golang.org/grpc` 2, `google.golang.org/protobuf` 1, `github.com/quic-go/quic-go` 1.

## Could chain validity or confidence filter the false alarms? No (measured)

| `called` answers | chain valid | chain not valid |
|---|---|---|
| truly `called` | 21 | 38 |
| truly not `called` (false alarm) | 1 | 9 |

Turning answers with an invalid chain into `not_called` would remove 9 false alarms but miss 38 real `called` pairs.
Confidence does not separate them either. The false alarms have confidence 0.8 to 1.0, the same range as the true
`called` answers. The model only ever used 6 confidence values (0.8, 0.85, 0.9, 0.95, 0.99, 1.0), so the
precision-recall curve has few points. This fits the warning that LLM confidence is poorly calibrated.

## What this suggests for prompt version 4 (not applied; for the user's decision)

1. **Misses:** say explicitly that a vulnerable type can become an interface value inside its own module, and that
   interface calls in the standard library (`io.Reader.Read`, `error.Error`, `fmt` printing, `http.RoundTripper`)
   count when repo code reaches them. A tool or packet line could also list where the dependency itself converts the
   vulnerable type to an interface (the index already has these `conv` records).
2. **False alarms:** when a `called` chain fails the check, the repair turn could allow tool calls (p3 allows none),
   so the model can look up the missing link instead of guessing.
