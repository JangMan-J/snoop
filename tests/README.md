# Running the tests

Run `cargo test` from the repository root. Run the Python checks with
`uv run python -m unittest discover -s tests`.

- `common/` provides local clients, mock upstreams and harness helpers.
- `support/synthetic_bundle.rs` constructs exchanges and exports them to a temporary directory. The consumer tests use `support/contract_import.rs` and `fixtures/contract-v3/schema.sql` to check the result independently.
- `fixtures/pi-store/` contains synthetic configuration cases shared by the Rust and JavaScript host matchers, including missing and malformed files.
- `support/mcp_server.py` answers synthetic JSON-RPC requests over stdio.
- `e2e_test_suite.rs` exercises both `diff` modes in a directory containing only two generated captures.

Keep personal captures, account identifiers and recorded traffic out of tests.
