# muse harness

Meta's Muse Code CLI (`muse`, verified with 1.5.0-R11039.1 and 1.4.0-R4302.1). Registered as built-in harness `muse`; provider `meta` (`providers/meta.json`).

## Wire

- Host `api.meta.ai`. Model turns: `POST /v1/responses` (OpenAI Responses API, SSE) and `muse acp` (ACP JSON-RPC over stdio). Catalog: `GET /muse-code/models` (`/data[].id`).
- User-Agent `muse-build/<version> (non-interactive; <os>-<arch>; build <sha>)` or `muse-code/<version>` → wire label `muse`.
- Tools: Muse 1.5+ wraps its built-in tools in a single `type: "namespace"` entry (`{"type": "namespace", "name": "muse", "tools": [...]}`), qualified on the wire as `muse.<tool_name>`.
- Headers of note: `x-client-id: tbh:exec`, `x-meta-ai-gateway-session-id` and `x-tbh-session-id` (same value per session), `traceparent`.
- One `muse exec` prompt produces several `/v1/responses` calls (main turn plus short auxiliary turns with empty `instructions` and `reasoning.effort: minimal`).

## Identity

- Process: `~/.local/bin/muse` is a bash wrapper that execs `muse-bin-<version>`; peer lookup and `HarnessRegistry::identify` map both names to `muse`.
- Not a Node process, so `snoop-hook.cjs` does not apply.

## Interception

### Muse 1.5+

Muse 1.5+ honors `HTTPS_PROXY`/`ALL_PROXY` and `SSL_CERT_FILE` (`~/.snoop/ca-bundle.crt`) out of the box, so `snoop capture -- muse exec "<prompt>"` and `snoop replay prompts -H muse` require no `settings.json` changes (`TrustMode::Both`).

### Legacy Muse 1.4.0 workaround

Muse 1.4.0 ignored `SSL_CERT_FILE` and `NODE_EXTRA_CA_CERTS`, trusting only `endpoint_transport.ca_bundle` from `$XDG_CONFIG_HOME/muse/settings.json`, and rejected `ca_bundle` without a `client_cert`/`client_key` pair ("mTLS requires both client_cert and client_key"). snoop's MITM does not request a client certificate, so a local pair satisfied the 1.4.0 config validator.

One-time setup for the legacy client:

```sh
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 \
  -subj /CN=snoop-muse-client -keyout ~/.snoop/muse-client.key -out ~/.snoop/muse-client.crt
chmod 600 ~/.snoop/muse-client.key
```

```json
"endpoint_transport": {
  "ca_bundle": "~/.snoop/ca-bundle.crt",
  "client_cert": "~/.snoop/muse-client.crt",
  "client_key": "~/.snoop/muse-client.key"
}
```

Use absolute paths in the real file. `ca-bundle.crt` is system roots plus the snoop CA, so direct (unproxied) muse traffic still validates. Deleting `~/.snoop/ca-bundle.crt` breaks muse until the key is removed. Without this setup, any muse run through the snoop proxy fails with `transport error: error sending request for url (https://api.meta.ai/v1/responses)`, because `api.meta.ai` is a capture host.
