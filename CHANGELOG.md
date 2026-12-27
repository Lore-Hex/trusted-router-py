# Changelog

## 0.14.4

- `messages()` and `responses()` wait up to an hour for their answer. They gave up after two minutes, though
  the gateway allows an answer an hour, and nothing of it arrives before it is complete. The limit is for each
  attempt. A `timeout` that you give, to the call or to the client, counts as before, and so do the timeouts of
  an `httpx` client that you pass in. Every other call keeps its limit; `chat_completions()` and `fusion()`
  read a stream, so a long answer never needed more there. The new `DEFAULT_ANSWER_TIMEOUT_SECONDS` is the hour.
- The clients that the SDK makes ask the system to check a silent connection once a minute. A connection that
  died without a word ends the wait after about two minutes, not after the hour.
- With a `gateway_policy`, an `AsyncTrustedRouter` call that is cancelled while it waits for its answer ends
  within about a second. It waited for the answer. A read timeout of `None`, which is no limit, was one of 60
  seconds there, and is none now. The limit holds too when the call has to wait for one of the program's threads.
- `responses_input_tokens()` obeys its `timeout`, which it ignored.

## 0.14.3

- The README calls sealed batches and sealed Pool orders end-to-end encrypted. In a sealed
  batch created from 2026-12-27T00:00:00Z on, a request goes to a confidential provider
  unless its body names a lower privacy level; the README says how. The gateway does this,
  so it holds for every version of this SDK.
- `ProviderPreferences(min_privacy="open")` is accepted. It allows any provider, as `"any"`
  does.

## 0.14.2

- Encrypted (sealed) batches and sealed Pool orders are no longer a preview. The
  README and the docstrings say so; the code is the same as in 0.14.1.

## 0.14.1

- `ProviderPreferences(min_privacy="trusted")` is accepted. It asks for the providers on
  TrustedRouter's Trusted list, and uses the verified connection as `"verified"` does.

## 0.14.0

- Sealed Pool orders are part of the preview: `client.batches.create(pool=...)`,
  on `/v1/chat/completions`, `/v1/responses` and `/v1/messages`, with a grade as
  the model. For now a sealed order takes a `finish_within` from 60 seconds to
  three days, `"on_deadline": "cancel"`, which has to be given, and confidential
  providers only. The README says how such an order ends, what it costs and what
  stays visible. What is sealed has not changed.
- When the gateway does not take a term, `create` names it: in the message, which
  says what a sealed order may have there, and in the new
  `SealedCreateError.param` (`pool.on_deadline`, say). For a model that is no grade
  it says which grades there are.
- When the gateway takes no sealed Pool orders from the account
  (`sealed_pool_unavailable`, `param` is `pool`), `create` returns the job if its job
  file already has an acceptance. Otherwise the error says that the same bytes can go
  later, as long as no acceptance is known. If the client knows that the body may have
  been sent before, it is a `SealedCreateUncertainError`: the earlier sending may have
  been accepted, so `refresh()` the job first, once no other call is working on its job
  file. Before, the error said that sending the body again would not help.
- The errors that report `410 batch_expired` for a Pool order say that reading ends 25
  days after `ended_at`. They said 28, which is right for the other sealed batches.

## 0.13.1

- Support the `verified` privacy floor with data collection denied. The existing `confidential` spelling remains available.

## 0.13.0

- `client.batches` (sync and async): batches, sealed by default, as a preview,
  for the gateway's four batch endpoints.
  `create` checks the sealing key, seals every request on this machine to it
  (when its attestation token was minted, an enclave running an image on the
  signed custody list held its private half), writes a sealed job file and the
  sealed body before it sends the batch, and accepts the batch only on what the
  key's epoch signed for it. `refresh` checks a receipt the job file does not
  hold yet and, once the job has ended, the signed summary; a running job's
  status and counts are the gateway's word, unchecked. `wait` ends on a summary
  that verifies, and returns that status. `results` yields nothing until the
  summary and the whole set of answers have passed their checks. In the
  preview, a finished sealed batch is served for 28 days after its signed
  summary's `ended_at`. From then on a read is answered `410 batch_expired`
  while the gateway still has the summary, and nothing is promised once it has
  not. A sealed create with `pool` is refused (`sealed_pool_unavailable`), as
  is one for an orchestration model such as Fusion, an advisor or Polyphemus
  (`sealed_model_unavailable`); an item whose body asks for such a model or
  tool, or for web search, fails and is not charged. `partial_results` and
  `delete` are kept for compatibility and raise: the preview serves complete
  results only and has no owner deletion. After `410 sealing_key_lost` the
  errors say how to ask for a refund. A create whose outcome is not known is
  sent again byte for byte, always with the API key the call began with; the
  SDK never seals the same requests twice by itself. No attempt starts once the
  call's `timeout` is over, and a call ends early when its next attempt would
  start later than that. `replaces=` names only a job not known to be accepted,
  checked again before publishing or sending the new job.
  `create_unsealed` and `retrieve_unsealed` keep today's unsealed batches.
  `delete_unsealed` is a compatibility method only: the gateway has no route
  that deletes a batch, so it raises `NotFoundError`.
- What goes wrong with a sealed batch raises an error of a family of its own
  (`SealedBatchError`), not `TrustedRouterError`. (`AttestationVerificationError`,
  for a model that needs an image-pinned `gateway_policy`, is in neither.) Sealed
  transport errors omit the original request, response and exception. An
  unreadable response leaves the outcome unknown. When a response hook of the
  caller's HTTP client raises for the status of the SDK's own request before the
  answer is read, the SDK goes by that status; an error about any other request
  is no answer. A verified validation error can include private details from the
  decrypted rejection message. On a read's 404, `proof_of_acceptance` reports
  whether the signed receipt is saved.
- To create sealed batches, install `trustedrouter[sealed]`: a new sealed
  `create` needs both `cryptography` and the Sigstore verifier, and refuses to
  seal when one of them is missing. The X-Wing suite needs a `cryptography` with
  ML-KEM-768, and X25519 is used otherwise.
- Added the optional `trustedrouter[sealed]` extra with `cryptography>=47.0.0`
  and Sigstore verification of signed custody lists. X-Wing also requires
  backend support for ML-KEM-768. A new `create` reads the `/sealing-key` answer
  as it arrives (at most 2 MiB as sent and 1 MiB once decoded, asking only for
  identity, gzip or deflate), gets the attestation key set from Google, and asks
  both trust hosts for their custody list and its Sigstore bundle. The fetches
  from Google and the trust hosts use an HTTP client of their own (no proxy, CA
  bundle or credential from the environment; 10 seconds per fetch in all, from
  the name lookup to the end of its body). It needs one host's list to verify
  against that host's own bundle, under a Sigstore root from sigstore-python's
  TUF update, which is due 12 hours after a refresh that succeeded or 10 minutes
  after one that failed and runs at the next check (the packaged root until a
  refresh succeeds). It prepares the body file, the seal ID and the result
  key before the key's `GET`; once the checks pass, it checks the token's and
  the list's times, the newest list (the newest of those the check kept that is
  within its times then), the Sigstore root and the seal window again at a
  fresh reading of the clock and encapsulates to the epoch's key in one hold of
  a lock, then applies the same rules once more. Conflicting custody lists
  with the same issue time end the call immediately. Other failures at either
  decision allow one retry of the key step. Its trust client writes no TLS
  key log, the key's `GET` carries none of the client's query parameters, and
  an async create returns only once its worker thread has. It refuses to seal
  (`SealingKeyError`) unless every check passes. Sending a stored body again
  does not fetch or check the key again. A gateway that does not take sealed
  batches from an account answers its create as an unknown field:
  `SealedBatchesNotTakenError` on the first attempt of the call that sealed the
  body, and `SealedCreateUncertainError` on any later attempt and for a stored
  body, since an earlier sending may have reached an instance that took it.
- The job file and the sealed body are written readable by their owner only
  (mode 0600) on Linux and macOS. Windows does not keep that mode: keep them in
  a folder only you can read.
- The command-line tool has two commands for sealed batches, `trustedrouter
  batch inspect JOB` and `trustedrouter batch verify JOB SAVED_RESPONSE`. Both
  read local files only, call no service, and print compact JSON of their own
  form whether or not `--json` is given. There is no `batch create` or `batch
  results` command yet: use the library's own calls.
- The shared sealed batch test vectors of the gateway repository are copied into
  `tests/fixtures/sealed-batches/` by `scripts/sync_sealed_vectors.py` from a
  commit of the gateway repository (never its working tree), and the check fails
  when the copy is stale. Every case of every set is run except the accumulated
  ML-KEM-768 vector; the deletion markers and the other objects only the gateway
  stores are named, not run. A CI job runs the sealed tests with cryptography
  50.0.2, which checks the X-Wing cases of every vector file the tests run.
  Another runs the sealing-key checker's tests on Linux, macOS and Windows.

## 0.12.0

- Verify AWS Nitro hardware evidence on the inference TLS connection using an
  explicit non-debug PCR0 pin. GCP and Nitro policies cannot silently substitute
  for one another.
- Verify Sigstore-signed GCP accepted-image policies against an independent
  checkpoint and bind the connection policy to one reviewed image. This checks
  release provenance, not independent build reproducibility.

## 0.11.0

- Confidential and Trusted chat require an image-pinned gateway policy and use
  the same GCP-attested TLS session for the prompt. This includes asynchronous
  clients, streaming and retries. AWS and Azure verification are not supported
  by this transport. Standard and control-plane requests remain available.

## 0.10.1

- Renamed the SDK distribution to `trustedrouter`; `trusted-router-py` is
  retired and no longer installable. No API changes.
- `trustedrouter` 0.10.0 was a broken metadata-only alias and should not be used.
  Install `trustedrouter>=0.10.1` for the real SDK.

## 0.10.0

- Accept `trusted_router` as an alias for `trustedrouter`, sharing the same
  modules and classes under both spellings.
- An ordinary package or module named `trusted_router` on disk elsewhere on the
  import path (`.py` source or compiled `.pyc`, loaded by Python's standard file
  loaders) takes precedence. Zip archives, namespace directories and custom
  loaders are not detected.
- Nothing else changed.

## 0.9.0

- `verify_gateway_attestation_document(document, policy=..., nonce_hex=...)`:
  document-only gateway attestation for callers that cannot see their TLS
  connection, which includes every `httpx` caller. It runs every token check
  `verify_gateway_attestation()` runs (Google signature, issuer, audience,
  expiry, production Confidential Space claims, image pins) and requires a
  fresh 16–64-byte caller nonce in `eat_nonce`, but claims no TLS binding. Its
  `GatewayAttestationDocument` result has `binding == "none"`, no
  `cert_sha256`, and `cert_sha256_candidates` for callers who later hold the
  certificate. Live gateway tokens carry the certificate hash only as an
  `eat_nonce` entry, so until now nothing could pass without the certificate.
- `binding: "none" | "tls-cert" | "tls-exporter"` on every
  `GatewayAttestation` (type `AttestationBinding`, also in `as_dict()`),
  reporting which connection evidence was actually compared.
  `verify_gateway_session()` and `fetch_attestation_again()` report
  `"tls-exporter"`; `tls_cert_der` gives `"tls-cert"`; a certificate hash that
  is only claimed by the token, or only matched against a policy pin, gives
  `"none"`. The field defaults to `"none"`, so existing constructors keep
  working.
- `client.attestation(nonce_hex=...)` (sync and async) sends the challenge as
  `/attestation?nonce=`. Without it the request is unchanged.
- `trustedrouter attest --verify` sends a fresh nonce and verifies the document
  with `verify_gateway_attestation_document()`; it failed against the live
  gateway before ("JWT does not commit to a TLS cert SHA-256"), for the reason
  above. Its JSON `data` now carries `binding`, `nonce`, and
  `cert_sha256_candidates` instead of `cert_sha256`.
- `verify_gateway_attestation()` behaves as before. When it cannot find a
  certificate commitment without `tls_cert_der`, the error now names the
  document-only verifier.
- Internal: a live-gateway claims fixture (container env stripped) and three
  document-mode mutations in the mutation gate.

## 0.8.0

- Offline signed inference receipt verification: `trustedrouter.receipts.verify_receipt()`
  accepts a compact or flattened JWS and fails closed with typed errors —
  structure (duplicate JSON keys rejected), header, Ed25519 signature,
  `rv`/`iat` (60 s future skew, optional max age), nonce, tee-verified
  claims, and both captured-stream hash domains. `ReceiptCapture` preserves
  exact wire bytes from a streaming response. GCP attestation chains verify
  through the package's existing verifier with the receipt-key commitment
  checked by set membership; `aws-nitro-cose` and `azure-maa-jwt` raise
  `UnsupportedAttestationError` rather than skipping. The enclave-generated
  parity fixtures are byte-identical across all six SDKs.
- Receipt-key attestation binding mode: compact receipts verify fully when
  the caller supplies the attestation document pinned by `att_sha256`
  (`verify_receipt(attestation=...)`); the live-gateway path and its
  TLS-channel requirements are unchanged.
- **Receipt verification fails closed by default**: request and response
  bindings are required unless explicitly disabled, `expected_issuer` is
  required and compared as a canonical origin, and the receipt's `iss` is
  never followed.
- Boundary audit: every value that enters from the wire, storage, argv, or
  env is checked before use, so malformed responses raise the SDK's typed
  protocol error instead of `AttributeError`/`KeyError`. The `/auth/keys`
  exchange requires only `key` (a string) and passes every unknown field
  through; the old coercion that turned a missing key into an empty string
  is gone. `/auth/userinfo` requires `data` to be an object and accepts the
  legacy `{"sub": null, "workspace_id": ...}` shape. Header lookups and
  merges are case-insensitive everywhere.
- Packaging: the sdist ships only the library (no tests, fixtures, scripts,
  or CI files); complete metadata (license files, keywords, per-version
  classifiers, documentation and issue URLs). Every README example executes
  in the test suite and the CLI is covered against the installed wheel.
- Internal: mypy strict on the package, expanded ruff rules, a shared
  cross-SDK auth wire fixture, and a fails-without-fix mutation gate in CI.

## 0.7.0

- Promoted the bundled `trustedrouter` command from a gateway sniff-test helper
  to the official agent-grade CLI. It now supports prompt stdin, `--version`,
  deterministic `--json` success/error envelopes, JSON Lines streaming, and
  documented stable exit codes while preserving the existing plain commands.
  Stdin is bounded at 8 MiB, numeric options fail before networking, 401/403
  share the authentication/permission exit contract, and base/control/workspace
  configuration can come from documented environment variables. Attestation
  JSON distinguishes raw, identity-verified, and TLS-session-verified results;
  only session verification accepts `--connect-ip` or claims same-socket
  binding. SDK exception types are consistent with the JavaScript CLI.
- Typed inference and control-plane mutation helpers now mint one stable
  `Idempotency-Key` per logical call and reuse it for every attempt. The generic
  `request()` escape hatch remains deliberately unkeyed; callers must provide
  `idempotency_key=` to authorize ordinary status retries or replay after an
  ambiguous write.
- Standalone sync and async OAuth exchanges now install the same marker-scoped
  terminal header scrubber used by SDK clients, preventing an injected
  `httpx` request hook from restoring ambient credentials while leaving the
  shared client's unmarked traffic unchanged.

## 0.6.0

- Added client-observed reliability telemetry, enabled by default only when both
  the inference and control planes use TrustedRouter hosts. Exact per-minute
  counters and sampled request diagnostics report endpoint class, method,
  streaming and provider-pinned flags, model identifier, attempt host/outcome,
  bounded error class and status, retry hints, elapsed/TTFB/TTFT/total timing,
  request ID, failover, timeout phase, configured timeout, SDK/runtime/OS/arch,
  latency histograms, sample reason/rate, and bounded delivery ages. Telemetry
  payloads never contain prompts, completions, message text, workspace/key/user/
  session IDs, IP addresses, or hostnames of custom endpoints.
- Added the bounded `x-tr-client` per-attempt header so the gateway can correlate
  retries and failover without receiving request content. Disable both the
  header and reporter with `telemetry=False`, `TRUSTEDROUTER_TELEMETRY=0`, or
  `DO_NOT_TRACK=1`; custom inference or control hosts default to disabled.
- Added `TRUSTEDROUTER_TELEMETRY_DEBUG=1` to echo the exact outbound batch JSON
  to stderr. The out-of-engine reporter retains counters for up to 24 hours and
  512 KiB, sends one bounded batch at a time, and backs off for 429, 503, and
  transport failures without delaying inference. See
  [Telemetry](https://trustedrouter.com/docs/telemetry) for the full disclosure.
- Restructured the internals into the harmonized layered architecture
  (policy kernel / plane router / transport engine / attempt assembly /
  stream codec / error taxonomy / orchestration builders / facades), with
  `trustedrouter.client` kept as a full compatibility re-export shim. The
  public API and import paths are unchanged.
- Behavior change: streaming methods now gate the transport-error domain
  advance on `regional_failover`, matching `request()` and the documented
  intent ("`regional_failover=False` is an instruction, not a hint").
  Previously the 11 streaming loops could move a `regional_failover=False`
  client onto an alias domain after a connection failure.

## 0.4.0

- Changed the default inference API base to `https://api.trustedrouter.com/v1`.
- Added `DEFAULT_CONTROL_BASE_URL` and `control_base_url=` for control-plane calls.
- Routed catalog, account, billing, OAuth, and broadcast calls to the control
  plane at `https://trustedrouter.com/v1` by default.
- Kept `base_url=` scoped to inference-plane calls; overriding `base_url` no
  longer affects catalog, account, billing, OAuth, or broadcast calls.
- Changed regional failover to re-request the global load-balancer apex and
  removed per-region hostnames.
