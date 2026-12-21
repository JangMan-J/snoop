# snoop — domain vocabulary

The words this repository uses, with the thing each one names and the words to avoid in its place. Grounded in `src/`, `providers/`, `AGENTS.md`, and `docs/adr/`. Where two terms are routinely confused, the entry says how to tell them apart.

See `docs/README.md` for the map of documents, and `AGENTS.md` for working rules.

## The wire

**Exchange**
One request and the response it produced, as snoop saw them on the wire. The unit of capture; carries an `exchange_id`. For WebSocket sessions, each client message and the server frames that follow it become one derived exchange (`method: "WS"`, ADR 0010).
_Avoid_: call, turn (a turn is a harness/model concept), request (half an exchange).

**Capture**
The append-only `capture_*.jsonl` a daemon writes, one record per exchange, plus the pretty-printed `capture_*.json` / `latest.json` mirror. Created at daemon start, before any traffic (mode 0600). Lives under `model-capture-logs/<port>/run_<id>/`, gitignored.
_Avoid_: log (too generic), trace (reserved for exec traces).

**Capture record**
One line of a capture: the request and response metadata, `channel`, `probe_id`, transport flags, provenance, and references to sidecars. The schema is `snoop.v2`. Bodies are *referenced*, not inlined, when the capture spec is `full`.
_Avoid_: row (a database word), entry.

**Sidecar**
A content-addressed file beside the capture holding what the record references: `<sha256>.http.body` (the exact wire bytes), `.body` (decoded entity), `.headers.json`, `.http.timing.json` (per-chunk arrival). Named by digest, verified by digest and length on read. `model-capture-logs/sidecars/` is the repo's **lossless store**; every other store derives from it.
_Avoid_: attachment, blob, artifact (the contract-export word).

**Zero-loss wire invariant**
Raw payloads and JSON keys (`thinking`, `tools`, `messages`, `system`, unknown extensions) are captured as-is: no renaming, no dropping. A consumer that cannot represent a field keeps the bytes and reports a gap; it never silently narrows.
_Avoid_: lossless-ish, best-effort.

**Capture spec**
What a daemon is recording, as reported by `/__snoop/health`: `full` means `http_raw` sidecars and bodies are both on. Recorded on the run manifest so a reader knows whether missing bodies are a gap or a setting.
_Avoid_: capture mode, verbosity.

**Transport**
How the response arrived: `http` (one body), `sse` (event stream), `ws` / `ws-turn` (WebSocket session / derived turn). Newline-delimited JSON and binary event streams are currently labelled `http` — a known coverage gap, not a classification.
_Avoid_: protocol (that is HTTP/WS), format.

**API**
Which request dialect an exchange speaks — `anthropic-messages`, `openai-chat-completions`, `openai-responses`, `gemini-generate-content`, `cloudcode-generate-content`, `ollama-chat`, … — classified from **wire facts only**: the method, the path, and which JSON pointers the request body contains (`{model, messages, max_tokens}` on `/v1/messages` is Anthropic Messages; `{model, input}` on `/responses` is OpenAI Responses, over HTTP or a WebSocket turn). The host is never an input: `openrouter.ai/api/v1/chat/completions` carrying `{model, messages}` *is* `openai-chat-completions` whoever answers, and a `127.0.0.1` fixture speaking that shape is that API, not "ollama". Control-plane calls have no API and classify as null with a reason.
_Avoid_: provider (who you connected to — a weaker, host-level claim), protocol (HTTP/SSE/WS are protocols; this is the dialect carried over them), dialect in code (the field is `api`).

**Terminal**
Why a stream ended, in two independent parts: the `semantic` end marker the provider emitted (`[DONE]`, `message_stop`, `response.completed`, …) and the `transport_outcome` snoop observed (`clean-eof`, `upstream-failure`, `downstream-failure`, …). A semantic terminator never erases a later transport failure.
_Avoid_: finish reason (a model field), EOF alone.

## Who sent it

**Harness**
The agent program on the client side of the proxy, **as the wire declares it**: `request.harness` is `claude-code`, `codex`, `opencode`, `antigravity`, `pi`, `grok`, an SDK user-agent verbatim, or `unknown`. A harness that spoofs another's headers *reports as what it mimics*. This is a label read off the bytes, never an inference.
_Avoid_: client (ambiguous with the HTTP client), agent (ambiguous with the model's agent loop), app.

**Channel**
The **out-of-band** identity of who sent an exchange, resolved in order: `X-Snoop-Channel` header > port allocation > peer-process lookup via `/proc` (`src/peer_identity.rs`) > `default`. Recorded as `CaptureRecord.channel`. Parity groups by channel when present, never by harness label alone, because the label can lie and the channel cannot.
_Avoid_: harness (see above — the two are deliberately distinct), source, origin.

**Provider**
The upstream endpoint *definition* snoop uses to read an exchange, declared in `providers/*.json`: hosts, routes, header rules, body pointers, catalog shape, lane keys. Never hard-coded in `src/proxy.rs` or `src/models.rs`. `~/.snoop/providers` is a resynced override copy. Which providers exist, their hosts, and their API dialect names come from pi's model store, not from these files (see `docs/provider-sync.md`); the files keep only what the store cannot supply, and serve as the offline fallback. A provider definition says how to *read* an endpoint; it does not say **who answered**. The same host serves many operators (`openrouter.ai` fronting ModelRun and Nvidia on consecutive requests), a Google host serves Claude, and `127.0.0.1` is whoever is listening. Who ran the model is a claim the response body may make (`reported_models`, a gateway's `provider` field) — an interpretation with a named basis, never a fact derived from the URL.
_Avoid_: vendor, backend, operator (who answered is a separate, weaker claim), upstream (upstream is the *connection*, provider is the *definition*).

**Probe**
A scripted scenario run through the proxy to elicit specific behavior, identified by `X-Snoop-Probe-Id` and recorded as `CaptureRecord.probe_id`.
_Avoid_: test (tests live in `tests/`), experiment (a parity-engine word).

**Run / run manifest**
When snoop *launched* the harness (`snoop capture <harness>`), the run is that launch and the manifest is its provenance: `harness_name`, `harness_version`, `executable_path`, `libraries`, `snoop_version`, `capture_schema`, `redaction_policy`, `harness_config`, `capture_spec`. Provenance beats channel beats wire label for run identity. Secret values in `harness_config` are hashed, never stored.
_Avoid_: session (a harness concept), job.

**Daemon**
A long-lived proxy on one `SNOOP_PORT`. Port-scoped: `snoop stop` stops only that port's daemon, and `daemon-state.json` names only the *last* daemon started, so parallel daemons on other ports survive. Ends open WebSocket sessions gracefully on SIGTERM so the last turn is written.
_Avoid_: server, service, proxy (the proxy is what a daemon *runs*).

**Interceptor / hook**
How a process is made to talk to the daemon. All injection is **launch-time**: snoop sets environment on a child it spawns; there is no attach to a running PID (Node's SIGUSR1 inspector could inject code, but that mutates the process and snoop has no such path; `strace` on a running client sees only TLS ciphertext).

Daemon ingress forms (`src/proxy.rs`, `pipeline.rs`, `websocket.rs`):
1. forward proxy, absolute-URI (`HTTP_PROXY`, plain http upstream);
2. `CONNECT` + TLS MITM (`HTTPS_PROXY`; client trusts `~/.snoop/ca.crt`, or `ca-bundle.crt` = system + snoop);
3. scheme-prefixed path `http://127.0.0.1:<port>/https://host/path` (`proxy.rs` `is_control_path`) — what the hook emits, and the plain WebSocket form;
4. base-URL mode: the client sends host-relative paths to the proxy as if it were the API; upstream comes from the provider matcher (`ProviderDefinition::target_base_url`);
5. WebSocket `Upgrade` relayed inside (2) and on (3).

Client injection (`src/harness_runner.rs`, `main.rs`):
- `snoop capture <harness>` and `snoop run <cmd>` both go through `HarnessRunner::run_command`: deploy `~/.snoop/snoop-hook.cjs`, `NODE_OPTIONS=-r <hook>`, then the overlay for the harness spec — `HTTPS_PROXY`/`HTTP_PROXY`/`WSS_PROXY`/`NO_PROXY=` when `honors_proxy_env`, CA trust by `trust_mode` (`Node` → `NODE_EXTRA_CA_CERTS`, `Ssl` → `SSL_CERT_FILE`, `Both`, `None`), `SNOOP_PORT`, `SNOOP_CHANNEL`. **No base URLs** (`include_base_urls = false`). `capture` also pins a run manifest.
- `eval $(snoop start)` (`handle_start`) prints the same exports into the current shell **plus** `ANTHROPIC_BASE_URL` / `OPENAI_BASE_URL` (`/v1`) / `GEMINI_BASE_URL` / `OLLAMA_HOST` → the proxy (`include_base_urls = true`). Every later child of that shell is instrumented; shell-scoped, not system-wide.
- `snoop-hook.cjs` (Node only, loaded by the preload) wraps `globalThis.fetch` and `https.request`; for provider hosts it rewrites to ingress (3) and adds `X-Snoop-Channel`. This is why Node `fetch`/undici is covered although it ignores `HTTPS_PROXY`.
- Harness `extra_env`: opencode gets `OPENCODE_CONFIG_CONTENT` pointing its provider baseURLs at the proxy; Muse 1.4 required a `ca_bundle` setting; see the [Muse version notes](docs/muse-harness.md).
- Manual: `curl -x http://127.0.0.1:<port> --cacert ~/.snoop/ca-bundle.crt`, or set a provider base URL yourself.

`deploy_interceptor()` installs and resyncs the hook and `~/.snoop/providers`. Control headers (`x-snoop-channel`, `x-snoop-probe-id`, client `host`) are recorded then **stripped** before forwarding (`pipeline::STRIPPED_HEADERS`).
_Avoid_: shim, plugin, MITM alone (the CA is one part of interception), attach (nothing attaches).

## What the model was offered

**Lane**
A grouping of exchanges within one channel by the provider's `lane_keys` (for agy: model, `requestType`, trajectory). A harness that runs several model conversations at once — a main agent, a tool-less `checkpoint`, a `web_search` helper, a subagent with `parent_cascade_id` — has several lanes. Toolset changes are tracked per lane.
_Avoid_: thread, conversation (the harness's own word for its DB), stream.

**Declaration**
One tool as the harness declared it to the model in a request (name, description, parameters, any provider-specific fields). Identified by `declaration_sha256`.
_Avoid_: tool definition (fine in prose, but the digest is of the *declaration*), schema.

**Toolset / toolset digest**
Every tool declaration in one request, plus non-function tool entries and `toolConfig`, hashed together: `toolset_sha256`. Two requests with the same digest offered the model exactly the same tools. Agy's three toolset *families* (Claude / Gemini / gpt-oss) differ only in one description.
_Avoid_: tool list, tools (the JSON key, not the concept).

**Tool contract**
The whole picture for a harness: which declarations it offers under which configuration (lane, model, flags), how it drives them (pairing, parallel calls, results, media, denials), and how that lines up with its own state and its binary. `snoop tool-contract <capture>` is the view.
_Avoid_: tool spec, API surface.

**Pairing**
Matching a model's tool *call* to the harness's tool *result* in a later request: by `id` when both sides carry one, else by name in order. A response counts once, at first appearance in history.
_Avoid_: correlation (reserved for WebSocket turn reconstruction), join (the H3 DB-step word).

## Derived stores and evidence

**Carving**
Capture-time dissection of a body into structural pieces (paths, SSE events, byte spans) **without interpreting meaning** — the structural carver (ADR 0009). Views are built on carvings; payload aliases are demoted.
_Avoid_: parsing (implies semantics), extraction.

**View**
A read-time rendering over a capture: tool-contract, correspondence, volatility, the legacy views. Views cite digests, not paths, and are deterministic over the same input.
_Avoid_: report, dashboard.

**Parity**
The [parity audit](src/parity_audit.rs) compares two capture archives for the same scenario. It uses the [semantic diff engine](src/semantic_diff/engine.rs) to pair exchanges, then reports coverage, differences and missing evidence. Channel or provenance identifies the client independently of the label it sends.
_Avoid_: diff (that is the DiffEngine), equivalence.

**Contract export**
The frozen interchange format snoop emits for external consumers: `snoop.contract.v3` — an `export.ndjson` of fixed row kinds (`artifact`, `exchange`, `request_path`, `response_path`, `stream_event`, `ws_message`, `model_catalog`, `exchange_boundary`, `exchange_timing`) plus a `bytes/` bundle of every referenced artifact. Row *shapes* are frozen; provider data travels as values and paths, never as new columns. Spec: `docs/contract-export-v3.md`.
_Avoid_: dump, backup, schema (the export has one; it is not one).

**Artifact**
In the contract export, one content-addressed byte blob in `bytes/`, named by `artifact_id` (sha256). The export's second lossless copy of what a sidecar holds.
_Avoid_: sidecar (the capture-side word for the same bytes).

**Evidence class**
What kind of claim a record can support: `live-observation` (bytes a real provider sent), `mock-serialization` (bytes a local fixture produced).
_Avoid_: source, confidence.

**Gap**
A named, recorded absence: a missing sidecar, an unpaired call, a field with no citation, an exec trace not collected. A gap is reported as `null` with a reason — never filled by a fallback, a guess, or a preview.
_Avoid_: error (a gap is often expected), unknown alone.

**snoop.db**
The optional parity/experiment store `snoop db import` builds (`src/store.rs`): runs → exchanges (parsed request JSON + a response *preview*) → experiments → diff results → attribution assertions. It is **lossy by design** — the diff engine wants parsed fields, not bytes — and is not the lossless archive. Sidecars are.
## Tooling words

**Gate**
The five checks every change must pass, run by `scripts/gate.sh`: git hygiene, `cargo fmt --check`, `cargo clippy -D warnings`, `cargo test`, release build + binary sync to `~/.local/bin/snoop`. "Done" means the gate passed.
_Avoid_: CI (there is none), checks.

**Binary sync invariant**
External harnesses execute `~/.local/bin/snoop`, so a change to the engine or proxy is not live until the release binary is copied there. The gate does it.
_Avoid_: install, deploy.
