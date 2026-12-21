# Provider sync — provider identity from pi's store

Snoop learns **which providers exist and where they are served** from pi, not from hand-edited lists. It does not read models: no model ids, aliases, context windows, cost, or thinking maps.

## What comes from where

| Fact | Source | Used for |
|---|---|---|
| Provider id, display name | pi (`models-store.json` key, `models.json` `name`) | Naming a derived provider |
| Endpoint host and base path | pi (`baseUrl`, provider or model level) | Capture-host selection, attribution |
| API dialect (`anthropic-messages`, `openai-completions`, …) | pi (`api`) | Choosing which manifest's wire format a derived provider reuses |
| Payload, system-prompt, tool and SSE pointers; catalog and tool-contract shapes; header signatures; endpoint path shapes | `providers/*.json` | Reading the wire. The store cannot supply these. |
| Offline fallback hosts | `providers/*.json`, plus the floor in `snoop-hook.cjs` | Capture when the store is absent or corrupt |

Credentials are never read: `apiKey` and `headers` in `models.json` are ignored.

## Inputs

`<agent-dir>/models-store.json` and `<agent-dir>/models.json`, where `<agent-dir>` is `$PI_CODING_AGENT_DIR` (a leading `~/` expands) or `~/.pi/agent`. Either file may be missing, unreadable, or corrupt: the result is no store providers and capture uses the checked-in manifests. The store is never a barrier to capture.

## One host rule, two implementations

`src/pi_store.rs` (the daemon) and `snoop-hook.cjs` (injected into harness processes) apply the same rule to every `baseUrl`:

0. Trim ASCII whitespace.
1. Remove `{...}` template tokens (`https://{location}-aiplatform.googleapis.com`).
2. Scheme must be `http`, `https`, `ws`, or `wss`.
3. The authority ends at the first `/`, `?`, or `#`; drop `user@`.
4. Split a trailing `:port` (bracketed IPv6 keeps its brackets).
5. Lowercase ASCII, strip leading non-alphanumerics and trailing dots.
6. The rest must be a DNS-style name or a bracketed IPv6 literal.

The result is a bare hostname. A host covers a request host when equal or when the request host ends with `.<host>`.

`tests/provider_store_conformance_test.rs` runs both implementations over every directory in `tests/fixtures/pi-store/` and requires the exact host list in `expected-hosts.json`. Change the rule in both files and the fixtures together.

## How a store provider resolves

For each store provider and each endpoint, in order:

1. **Covered.** A manifest host covers the endpoint host. The provider is attributed to that manifest. When several cover it, the best is the one whose `store_apis` names the provider's `api`, then one whose id equals the store id, then the lowest id. A *local* host (loopback, private address, `*.local`, single-label) is not identity, so it is covered only by a manifest that also lists the port: Ollama on 11434 yes, a vLLM on 8000 no.
2. **Extension.** Not covered, but a manifest has the provider's own id (Anthropic through a corporate gateway). The host is added to that manifest at runtime.
3. **Derived.** Otherwise the provider gets a definition with the store id as its id and the endpoint hosts. Its payload, system-prompt, tool and SSE sections are copied from the manifest whose `store_apis` lists the endpoint's `api`. An `api` no manifest names (`pi-messages`, `typesafe-system-one`) gives an empty dialect: the host is captured and attributed, the body is not parsed, and `providers status` lists it.
4. **Shared.** Two store providers with the same uncovered host and base path: the lexicographically first store id owns it; the other is reported as sharing it.

`detect_provider` then treats a declared host as identity: if any provider declares the request host, only those providers compete, and path, header and model evidence choose among them. An undeclared host scores every provider as before. Ties go to the earliest registry entry, and registry order is fixed: embedded manifests, then files in `~/.snoop/providers` and `./providers` by file name, then derived providers by id. Manifests the store binds to a provider it names move to the front (stable), so on `chatgpt.com` the store's `openai-codex` outranks the older `openai` manifest that also lists that host; without the store they tie and `openai` wins by order.

The registry is built when a process starts. After a `/login` or a `models.json` edit, restart the daemon (or start a new `snoop` command) to pick it up.

## Commands

```
snoop providers status [--json]        # what the live store resolves to; read-only
snoop providers explain <host> [path]  # which provider attributes a request, and why
snoop providers sync [--dir DIR]       # write manifests for store providers no manifest covers
snoop providers sync --check [--dir DIR]   # change nothing; exit 1 if generated files drifted
```

`sync` writes `<DIR>/<id>.json` (default `~/.snoop/providers`) with a `"generated"` marker, atomically, and removes generated files the store no longer implies. It never rewrites a hand-written manifest. With a missing or corrupt store it changes nothing and exits 0, so it is safe in scripts. `--check` has the same exit code rule, so a CI host without pi passes trivially.

Resync after changing providers in pi:

```
snoop providers sync
snoop providers sync --check     # exit 0 = in sync
snoop providers status           # recognized / derived / manual-only / unattributable
```

The daemon and interceptor work without `sync`: the same derivation runs at startup. `sync` makes the result visible, diffable, and available offline.

## Adding a provider

- **A provider pi knows** (built in, `/login`, or `models.json`): nothing to add. Run `snoop providers status`; it appears as recognized or derived.
- **A provider with a dialect no manifest has**: add `providers/<id>.json` (payload aliases, system prompt, tools, SSE delta, header signatures, path patterns, catalog), add it to `ProviderRegistry::EMBEDDED_PROVIDER_FILES` (the test `every_checked_in_manifest_is_embedded` fails otherwise), and list the pi `api` names it speaks in `store_apis` if other providers should reuse its dialect.
- **A provider pi cannot name** (a loopback server on an unusual port, an endpoint outside pi): a hand-written manifest, as before.

## What remains manual

- Wire format, redaction, path shapes, header signatures, catalog and tool-contract sections: the store has none of it.
- `matching.hosts` in manifests are kept as the offline fallback. `status` lists manifest hosts the store does not name.
- The offline floor `STATIC_HOSTS` in `snoop-hook.cjs` (including Groq, Together and an Alibaba endpoint that have no manifest): tests pin it so capture survives a missing store.
- `model_patterns` in manifests are model-level and were deliberately left alone.

## Limits

- A local server's host is not identity; two local servers are told apart only by port (manifest) or base path (derived). Host-only evidence on `localhost` goes to the first registry entry.
- A derived provider's base path is used for matching only on local hosts.
- `target_base_url()` (used for catalog fetches and for requests that arrive without a host) assumes `https` for a non-local host; a derived provider on plain `http` at a public host is attributed correctly but would be reached over `https` by those two paths.
