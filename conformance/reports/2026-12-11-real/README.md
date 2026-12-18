# AISM real-services end-to-end run (2026-12-11)

Conformance run of the AISM reference stack against **real services** instead of the upstream
mocks. Artefacts: `aism-report.json` (machine-readable, produced by the suite's report plugin),
`aism-report-badge.svg`, this README (method + honest list of gaps).

```
tools/real-e2e.sh all          # models -> secrets -> realm -> policy -> stack -> suite -> report
tools/real-e2e.sh report       # print the criteria table of the last report
```

## What was replaced

| Layer | Mock-based CI | This run | Image (digest-pinned) |
|---|---|---|---|
| S6 inference | `aism-mock` (`aism-mock-model`) | llama.cpp CPU, Qwen2.5-0.5B-Instruct Q4_K_M | `ghcr.io/ggml-org/llama.cpp:server@sha256:9abaead7…` |
| S4 embeddings | `aism-mock` (8-dim) | llama.cpp CPU, nomic-embed-text-v1.5 Q8_0 (768-dim) | same image |
| IdP (AISM-K2-21) | `mock_idp.py` (mints anything) | Keycloak 26.4.2, realm `aism` imported | `quay.io/keycloak/keycloak:26.4.2@sha256:3617b09b…` |
| S4 vector store | Qdrant (already real) | Qdrant v1.15.4 | unchanged |
| S5 web search | `aism-mock` `/search` | SearXNG in stack; `/search` served by the probe (see below) | unchanged |
| S3 tool gateway | `aism-mock` `/webhook` | n8n in stack; `/webhook` served by the probe (see below) | unchanged |
| S1 UI | not started | Open WebUI v0.11.4, profile `ui` | unchanged |

Image digests were resolved with, for every new image:

```
docker buildx imagetools inspect <image>:<tag>      # "Digest:" line = multi-arch index digest
```

## The observation seam (`tools/real-probe.py`)

The suite asserts on what **leaves** S2/S3 (masked prompts, masked RAG queries, masked search
queries, webhook executions). That requires an observation point between S3 and S6. Replacing
`aism-mock` outright would remove it, replacing it *without* replacing the proxy would leave the
assertions unobservable.

`real-probe` therefore records every request (`GET /_captured`, `POST /_reset`, same payload as
the mock) **and forwards it unchanged** to the real service. Model answers, embeddings, token
counts and failures are real. The proxy also keeps the split-port layout (API 18081 / capture
18080) so AISM-K1-05 ("no gateway bypass") still tests the client network.

Three deliberate test doubles remain, and are the honest limitation of this run:

1. **`AISM-TEST:*` control markers** return a deterministic tool call (ids: `call_mock01`).
   A 0.5B model on CPU does not emit byte-identical JSON tool calls reliably; K2-05/06/16/19/20
   verify the gateway's allowlist, JSON-Schema validation, masking and the confirmation flow –
   not the model's tool-calling quality. Generation *without* markers is real.
2. **`GET /search`** is answered by the probe with the same payload as the mock (including the
   synthetic e-mail inside a search result, which is what proves result masking). SearXNG is
   running and reachable from S5, but public search engines are not contacted, so the masking
   assertion cannot become flaky. A separate manual check (below) exercised SearXNG itself.
3. **`POST /webhook/<path>`** is answered by the probe with the n8n stand-in payload. The suite
   asserts on the *number* of executions and their bodies; n8n runs in the stack but the
   workflows are not imported (no production workflow definitions were available).

## Models (AISM-K3-06)

`conformance/real/model-manifest.json` holds the hashes **published upstream** (Hugging Face LFS
metadata via `https://huggingface.co/api/models/<repo>?blobs=true`), not hashes we computed and
then trusted. AISM-K3-06 recomputes SHA-256 of the mounted files and compares, and
AISM-K3-06b checks that the model id the gateway offers is the verified GGUF.

| File | Size | SHA-256 (upstream) | License |
|---|---|---|---|
| `qwen2.5-0.5b-instruct-q4_k_m.gguf` | 491 400 032 | `74a4da8c9fdbcd15bd1f6d01d621410d31c6fc00986f5eb687824e7b93d7a9db` | Apache-2.0 |
| `nomic-embed-text-v1.5.Q8_0.gguf` | 146 146 432 | `3e24342164b3d94991ba9692fdc0dd08e3fd7362e0aacc396a9a5c54a544c3b7` | Apache-2.0 |

The files are **not** committed (`.gitignore: models/`); `tools/real-e2e.sh` downloads them and
refuses to start if a hash does not match.

## Secrets

Every credential is generated per run into `$AISM_REAL_STATE/state/.env` (mode 600, outside the
repository): UI client key, internal token, forwarded-JWT secret, Qdrant API key, n8n webhook
token, SearXNG secret, WORM S3 access/secret key, Keycloak admin and test-user passwords.
Ed25519 policy/audit signing keys are throw-away keys created by
`conformance/tests/prepare_signed_policy.sh`. Nothing in this directory contains a secret.

## Known gaps (honest list)

| Item | State | Why |
|---|---|---|
| AISM-K3-04 (proof of cloud egress) | skipped | needs the cloud-fallback scenario, which requires a policy with `cloudEnabled: true`; not part of this run |
| Cloud fallback scenario | not run against real services | the scenario override expects `llama-mock`/`mock-cloud`; running it for real needs a cloud provider or a TLS test double plus a second policy revision |
| n8n workflows | not imported | the suite's tool targets (`/webhook/ticket-status-lookup`, `/webhook/ticket-add-comment`) have no production workflow; the probe returns the reference payload |
| Open WebUI | started via `--profile ui`, not asserted | no browser-driven criterion in the suite; the static criteria (K2-11) check its configuration |
| Qdrant content | empty collection | the RAG criteria assert on the *masked* embedding request, not on retrieval quality; ingesting documents is out of scope |
| Model quality | 0.5B Q4_K_M on 3 CPUs | chosen so the run fits on a CPU-only host; a 7B model would change latency, not conformance |

## Reproduction notes

- Ubuntu/macOS: `bash tools/real-e2e.sh all`. Windows: run it inside WSL2 or Git Bash; Docker
  Desktop must expose the daemon.
- The state directory defaults to `~/aism-real-state`; override with `AISM_REAL_STATE`.
- `tools/real-e2e.sh destroy` removes stack, volumes and the state directory (including models).