-- Reference projection for synthetic snoop.contract.v3 fixtures.
-- See docs/behavior-evidence-v3.md and docs/contract-export-v3.md.
PRAGMA foreign_keys = ON;
CREATE TABLE capture_artifacts (
    artifact_id TEXT PRIMARY KEY NOT NULL,
    record TEXT NOT NULL CHECK (json_valid(record)),
    path TEXT GENERATED ALWAYS AS (json_extract(record, '$.path')) VIRTUAL NOT NULL,
    bytes_len INTEGER GENERATED ALWAYS AS (json_extract(record, '$.bytes_len')) VIRTUAL NOT NULL CHECK (bytes_len >= 0),
    CHECK (length(artifact_id) = 64 AND artifact_id NOT GLOB '*[^0-9a-f]*')
);
CREATE TABLE exchanges (
    exchange_id TEXT PRIMARY KEY NOT NULL,
    capture_artifact_id TEXT NOT NULL REFERENCES capture_artifacts DEFERRABLE INITIALLY DEFERRED,
    request_artifact_id TEXT REFERENCES capture_artifacts DEFERRABLE INITIALLY DEFERRED,
    response_artifact_id TEXT REFERENCES capture_artifacts DEFERRABLE INITIALLY DEFERRED,
    session_id TEXT REFERENCES exchanges DEFERRABLE INITIALLY DEFERRED,
    record TEXT NOT NULL CHECK (json_valid(record)),
    evidence_class TEXT GENERATED ALWAYS AS (json_extract(record, '$.evidence_class')) VIRTUAL NOT NULL
        CHECK (evidence_class IN ('live-observation', 'mock-serialization')),
    transport TEXT GENERATED ALWAYS AS (json_extract(record, '$.transport')) VIRTUAL NOT NULL
        CHECK (transport IN ('http', 'sse', 'ws', 'ws-turn')),
    status INTEGER GENERATED ALWAYS AS (json_extract(record, '$.status')) VIRTUAL,
    request_evidence TEXT GENERATED ALWAYS AS (json_extract(record, '$.request_evidence')) VIRTUAL NOT NULL
        CHECK (request_evidence IN ('complete', 'interrupted', 'capture-disabled', 'persistence-failed', 'no-entity', 'unknown')),
    response_evidence TEXT GENERATED ALWAYS AS (json_extract(record, '$.response_evidence')) VIRTUAL NOT NULL
        CHECK (response_evidence IN ('complete', 'interrupted', 'capture-disabled', 'persistence-failed', 'no-entity', 'unknown')),
    CHECK ((request_artifact_id IS NOT NULL) = (request_evidence IN ('complete', 'interrupted'))),
    CHECK (response_artifact_id IS NULL OR response_evidence IN ('complete', 'interrupted')),
    CHECK (response_evidence NOT IN ('complete', 'interrupted') OR response_artifact_id IS NOT NULL OR transport = 'ws-turn'),
    CHECK (transport != 'ws-turn' OR session_id IS NOT NULL)
);
CREATE TABLE exchange_timing (
    exchange_id TEXT NOT NULL REFERENCES exchanges DEFERRABLE INITIALLY DEFERRED,
    side TEXT NOT NULL CHECK (side IN ('request', 'response')),
    timing_artifact_id TEXT REFERENCES capture_artifacts DEFERRABLE INITIALLY DEFERRED,
    entity_artifact_id TEXT REFERENCES capture_artifacts DEFERRABLE INITIALLY DEFERRED,
    record TEXT NOT NULL CHECK (json_valid(record)),
    state TEXT GENERATED ALWAYS AS (json_extract(record, '$.state')) VIRTUAL NOT NULL
        CHECK (state IN ('complete', 'interrupted', 'capture-disabled', 'persistence-failed', 'no-entity', 'not-recorded', 'not-applicable', 'unknown')),
    PRIMARY KEY (exchange_id, side),
    CHECK ((timing_artifact_id IS NOT NULL) = (state IN ('complete', 'interrupted')))
);
CREATE TABLE exchange_boundary (
    exchange_id TEXT NOT NULL REFERENCES exchanges DEFERRABLE INITIALLY DEFERRED,
    boundary TEXT NOT NULL CHECK (boundary IN ('received-request', 'forwarded-request', 'upstream-response', 'relayed-response')),
    head_artifact_id TEXT REFERENCES capture_artifacts DEFERRABLE INITIALLY DEFERRED,
    record TEXT NOT NULL CHECK (json_valid(record)),
    state TEXT GENERATED ALWAYS AS (json_extract(record, '$.state')) VIRTUAL NOT NULL
        CHECK (state IN ('observed', 'reconstructed', 'unavailable', 'not-applicable', 'capture-disabled', 'persistence-failed', 'unknown')),
    PRIMARY KEY (exchange_id, boundary)
);
CREATE TABLE stream_events (
    exchange_id TEXT NOT NULL REFERENCES exchanges DEFERRABLE INITIALLY DEFERRED,
    event_index INTEGER NOT NULL CHECK (event_index >= 0),
    raw_artifact_id TEXT NOT NULL REFERENCES capture_artifacts DEFERRABLE INITIALLY DEFERRED,
    record TEXT NOT NULL CHECK (json_valid(record)),
    PRIMARY KEY (exchange_id, event_index)
);
CREATE TABLE request_observed (
    exchange_id TEXT NOT NULL REFERENCES exchanges DEFERRABLE INITIALLY DEFERRED,
    path TEXT NOT NULL CHECK (path = '' OR substr(path, 1, 1) = '/'),
    record TEXT NOT NULL CHECK (json_valid(record)),
    verdict TEXT GENERATED ALWAYS AS (json_extract(record, '$.verdict')) VIRTUAL
        CHECK (verdict IN ('accepted-unverified', 'rejected', 'honored') OR verdict IS NULL),
    verdict_reason TEXT GENERATED ALWAYS AS (json_extract(record, '$.verdict_reason')) VIRTUAL
        CHECK (verdict_reason IS NULL OR verdict_reason IN ('status-not-classified', 'no-http-status', 'error-message-absent', 'proxy-response')),
    attribution TEXT GENERATED ALWAYS AS (json_extract(record, '$.attribution')) VIRTUAL NOT NULL
        CHECK (attribution IN ('exchange', 'field', 'none')),
    error_pointer TEXT GENERATED ALWAYS AS (json_extract(record, '$.error_pointer')) VIRTUAL,
    PRIMARY KEY (exchange_id, path),
    CHECK (verdict IS NOT NULL OR verdict_reason IS NOT NULL),
    CHECK (verdict IS NOT 'rejected' OR attribution != 'field' OR error_pointer IS NOT NULL),
    CHECK (verdict IS NOT 'honored' OR coalesce(json_type(record, '$.effect_proof'), '') = 'object')
);
CREATE TABLE response_observed (
    exchange_id TEXT NOT NULL REFERENCES exchanges DEFERRABLE INITIALLY DEFERRED,
    event_index INTEGER NOT NULL CHECK (event_index >= -1),
    path TEXT NOT NULL CHECK (path = '' OR substr(path, 1, 1) = '/'),
    raw_artifact_id TEXT NOT NULL REFERENCES capture_artifacts DEFERRABLE INITIALLY DEFERRED,
    record TEXT NOT NULL CHECK (json_valid(record)),
    stream_index INTEGER GENERATED ALWAYS AS (CASE WHEN event_index >= 0 THEN event_index END) VIRTUAL,
    PRIMARY KEY (exchange_id, event_index, path),
    FOREIGN KEY (exchange_id, stream_index) REFERENCES stream_events(exchange_id, event_index) DEFERRABLE INITIALLY DEFERRED
);
CREATE TABLE ws_messages (
    exchange_id TEXT NOT NULL REFERENCES exchanges DEFERRABLE INITIALLY DEFERRED,
    sequence INTEGER NOT NULL CHECK (sequence >= 0),
    raw_artifact_id TEXT NOT NULL REFERENCES capture_artifacts DEFERRABLE INITIALLY DEFERRED,
    record TEXT NOT NULL CHECK (json_valid(record)),
    PRIMARY KEY (exchange_id, sequence)
);
CREATE TABLE model_catalog_observed (
    exchange_id TEXT NOT NULL REFERENCES exchanges DEFERRABLE INITIALLY DEFERRED,
    model TEXT NOT NULL,
    field TEXT NOT NULL CHECK (substr(field, 1, 1) = '/'),
    raw_artifact_id TEXT NOT NULL REFERENCES capture_artifacts DEFERRABLE INITIALLY DEFERRED,
    record TEXT NOT NULL CHECK (json_valid(record)),
    PRIMARY KEY (exchange_id, model, field)
);
-- API: the request dialect of the exchange, classified from wire facts only
-- (method, raw path, request-body pointers) and declared here by the test;
-- the host is never an input. `endpoint` is the normalized path (no leading
-- slash, no query), the same key the contract catalog uses for schemas.
-- `basis` records the pattern and pointers that proved the value, or the
-- reason a control-plane exchange classifies as null. This replaced the
-- host_provider_map / endpoint_map guess tables on 2026-10-04: a host does
-- not say who ran the model.
CREATE TABLE exchange_api (
    exchange_id TEXT PRIMARY KEY NOT NULL REFERENCES exchanges DEFERRABLE INITIALLY DEFERRED,
    api TEXT,
    endpoint TEXT NOT NULL,
    basis TEXT NOT NULL CHECK (json_valid(basis))
);
CREATE VIEW exchange_context AS
SELECT e.*, p.api, p.endpoint,
    json_extract(e.record, '$.target_host') AS target_host
FROM exchanges e LEFT JOIN exchange_api p USING(exchange_id);
CREATE VIEW request_facts AS
SELECT c.api, c.endpoint, c.target_host, c.transport, c.status, c.evidence_class,
       json_extract(c.record, '$.requested_model') AS requested_model,
       json_extract(c.record, '$.reported_models') AS reported_models,
       json_extract(c.record, '$.observed_at') AS observed_at,
       r.exchange_id, r.path, json_extract(r.record, '$.json_type') AS json_type,
       r.verdict, r.verdict_reason, json_extract(r.record, '$.attribution') AS attribution,
       json_extract(r.record, '$.error_code') AS error_code,
       json_extract(r.record, '$.error_message') AS error_message,
       r.error_pointer,
       c.capture_artifact_id, c.request_artifact_id
FROM request_observed r JOIN exchange_context c USING(exchange_id);
CREATE VIEW response_facts AS
SELECT c.api, c.endpoint, c.target_host, c.transport, c.evidence_class,
       r.exchange_id, r.event_index, r.path, json_extract(r.record, '$.json_type') AS json_type,
       json_extract(s.record, '$.wire_event') AS wire_event,
       json_extract(s.record, '$.data_type') AS data_type,
       coalesce(json_extract(s.record, '$.data_type'), json_extract(s.record, '$.wire_event')) AS event_type,
       c.capture_artifact_id, r.raw_artifact_id
FROM response_observed r JOIN exchange_context c USING(exchange_id)
LEFT JOIN stream_events s ON s.exchange_id = r.exchange_id AND s.event_index = r.event_index;
-- Direct listings only, keyed by the host that served them (a wire fact).
-- A gateway's listing describes many operators and stays in
-- model_catalog_observed without being asserted as the host's catalog.
CREATE VIEW catalog_facts AS
SELECT c.target_host, m.model, m.field, json_extract(m.record, '$.value') AS value,
       c.evidence_class, m.exchange_id, c.capture_artifact_id, m.raw_artifact_id
FROM model_catalog_observed m JOIN exchange_context c USING(exchange_id)
WHERE json_extract(m.record, '$.origin') = 'direct';
CREATE VIEW live_request_facts AS SELECT * FROM request_facts WHERE evidence_class = 'live-observation';
CREATE VIEW live_response_facts AS SELECT * FROM response_facts WHERE evidence_class = 'live-observation';
CREATE VIEW live_catalog_facts AS SELECT * FROM catalog_facts WHERE evidence_class = 'live-observation';
