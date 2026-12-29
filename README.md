# TrustedRouter Python SDK

[![PyPI version](https://img.shields.io/pypi/v/trustedrouter?logo=pypi)](https://pypi.org/project/trustedrouter/)
[![Python versions](https://img.shields.io/pypi/pyversions/trustedrouter?logo=python)](https://pypi.org/project/trustedrouter/)
[![CI](https://github.com/Lore-Hex/trusted-router-py/actions/workflows/ci.yml/badge.svg)](https://github.com/Lore-Hex/trusted-router-py/actions/workflows/ci.yml)
[![Typed with Pydantic](https://img.shields.io/badge/types-pydantic-e92063)](https://pypi.org/project/trustedrouter/)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Verifiable trust](https://img.shields.io/badge/trust-attested-16a34a)](https://trust.trustedrouter.com)

OpenAI-compatible Python client for [TrustedRouter](https://trustedrouter.com) —
the hosted, attested LLM router that lets you point one OpenAI-shaped client
at every provider (Anthropic, OpenAI, Google Vertex, Gemini, DeepSeek,
Mistral, Cerebras) and *prove* the prompt path doesn't log.

- Inference API: `https://api.trustedrouter.com/v1`
- Control API: `https://trustedrouter.com/v1`
- Trust release: `https://trust.trustedrouter.com`
- Source: `https://github.com/Lore-Hex/trusted-router-py`
- License: Apache-2.0

The PyPI package is `trustedrouter`. The former name `trusted-router-py` is
retired and no longer installable.

```bash
pip install trustedrouter                  # base client
pip install trustedrouter[attestation]     # + GCP attestation verification
pip install "trustedrouter[sealed]"        # + sealed (encrypted) batches
```

The import name is `trustedrouter`; `trusted_router` is also accepted as an alias.
An ordinary package or module named `trusted_router` on disk elsewhere on the import
path (`.py` source or compiled `.pyc`, loaded by Python's standard file loaders) takes
precedence. Zip archives, namespace directories and custom loaders are not detected.

## Quick start

```python
from trustedrouter import TrustedRouter, AUTO_MODEL

with TrustedRouter(api_key="sk-tr-v1-...") as client:
    resp = client.chat_completions(
        model=AUTO_MODEL,                     # "trustedrouter/auto" — multi-provider failover
        messages=[{"role": "user", "content": "hello"}],
    )
    print(resp.choices[0].message.content)    # typed: ChatCompletion model
```

`chat_completions(...)` defaults to `AUTO_MODEL` when `model=` is omitted, so
the simplest possible call is `client.chat_completions(messages=[...])`.

## Routing, privacy, and orchestration

The SDK exports stable aliases for normal routing (`AUTO_MODEL`, `FAST_MODEL`),
privacy (`ZDR_MODEL`, `E2E_MODEL`, `CONFIDENTIAL_MODEL`, `EU_MODEL`, `US_MODEL`),
and named orchestration models such as `SOCRATES_MODEL`, `PROMETHEUS_MODEL`,
`ZEUS_MODEL`, and `ATHENA_MODEL`.

Use `ProviderPreferences` when privacy or US provider jurisdiction must be a
hard routing requirement even with an explicit model. Use `EU_MODEL` for the
EU-focused routing pool:

```python
from trustedrouter import ProviderPreferences

response = client.chat_completions(
    model="z-ai/glm-5.2",
    messages=[{"role": "user", "content": "Review this contract."}],
    provider=ProviderPreferences.zdr(),
)
```

For Confidential or Trusted inference, install `trustedrouter[attestation]` and pass
`gateway_policy=AttestationPolicy(expected_image_digest=...)` when constructing the
client. Supply a reviewed production GCP image digest, including its `sha256:` prefix.
Then select `ProviderPreferences.confidential()` or the Trusted alias. The SDK verifies
the gateway on the same TLS connection before each inference attempt sends your key or
prompt. This transport verifies GCP Confidential Space only; it does not silently fall
back to ordinary HTTPS on AWS or Azure. The serving gateway enforces the upstream tier.

TrustedRouter's five atomic orchestration primitives have typed builders with
the same wire format in every official SDK: `fusion_tool` (Synth),
`advisor_tool`, `selector_tool`, `map_reduce_tool`, and `subagent_tool`.
Named models are the easiest defaults; builders are for custom compositions.

## Cost allocation tags

Attach up to 50 AWS-style string tags to an inference request. Tags stay out
of prompts and provider payloads and appear on TrustedRouter generation and
activity metadata.

```python
response = client.chat_completions(
    model="trustedrouter/zdr",
    messages=[{"role": "user", "content": "Summarize this contract."}],
    tags={
        "environment": "production",
        "team": "legal",
        "cost-center": "legal-01",
    },
    user="user_123",
    session_id="matter_456",
)
```

The same `tags`, `user`, `session_id`, and `trace` fields work with Responses,
Messages, and Embeddings. Request tags override API key default tags with the
same key.

## Fusion

Fan a request across a panel of models and let a judge model pick or synthesize
one answer. `fusion(...)` (and `AsyncTrustedRouter.fusion(...)`) returns the same
typed `ChatCompletion` as `chat_completions`. `FUSION_FREEDOM_PANEL`,
`FUSION_FREEDOM_FALLBACK_JUDGES`, and `FUSION_FREEDOM_FALLBACK_FINALS`
are the recommended most-permissive config.

```python
from trustedrouter import (
    TrustedRouter,
    FUSION_FREEDOM_FALLBACK_FINALS,
    FUSION_FREEDOM_PANEL,
    FUSION_FREEDOM_FALLBACK_JUDGES,
)

with TrustedRouter(api_key="sk-tr-v1-...") as client:
    resp = client.fusion(
        messages=[{"role": "user", "content": "explain how mRNA vaccines work"}],
        analysis_models=FUSION_FREEDOM_PANEL,       # the panel
        # omit selection_strategy to use synthesize_non_refusals
        fallback_judges=FUSION_FREEDOM_FALLBACK_JUDGES,  # tried in order if a judge refuses/fails
        fallback_final_models=FUSION_FREEDOM_FALLBACK_FINALS,  # tried in order for synthesis
        max_completion_tokens=800,
        timeout=600,
    )
    print(resp.choices[0].message.content)
```

Or build the spec with `fusion_tool(...)` and pass it to any chat call.
`preset="quality"` or `"budget"` selects a built-in panel.

**Every method returns a typed pydantic model** — IDE autocomplete + runtime
validation. Need a dict? Call `.model_dump()`:

```python
resp.model_dump()["choices"][0]["message"]["content"]
```

## Streaming

```python
for token in client.chat_completions_stream(
    model=AUTO_MODEL,
    messages=[{"role": "user", "content": "Write a haiku"}],
):
    print(token, end="", flush=True)
```

`chat_completions_chunk_stream(...)` yields the raw OpenAI
`chat.completion.chunk` dicts (with `finish_reason`, `model`, `id`) when you
need more than just the text delta.

## Async

Every method on `TrustedRouter` is mirrored on `AsyncTrustedRouter` as a
coroutine; streaming methods return `AsyncIterator`s. Use it from FastAPI,
asyncio, or any event-loop-driven app:

```python
import asyncio
from trustedrouter import AsyncTrustedRouter

async def main():
    async with AsyncTrustedRouter(api_key="sk-tr-v1-...") as client:
        async for token in client.chat_completions_stream(
            model="trustedrouter/auto",
            messages=[{"role": "user", "content": "hi"}],
        ):
            print(token, end="", flush=True)

asyncio.run(main())
```

## Bases and failover

Inference defaults to `https://api.trustedrouter.com/v1`. The default SDK client
probes the published US Central, US East, and Europe gateway health endpoints in
parallel on its first inference call, pins the lowest-latency healthy region for
the life of that client, and keeps the remaining regions plus the global apex as
idempotent failover targets. Reuse one client to preserve region affinity,
connection pooling, DNS caching, and improve prompt-cache locality.

Set `regional_affinity=False` to keep using only the global endpoint. A custom
`base_url=` is never probed or rewritten. An injected `httpx` client also leaves
affinity off by default; opt in explicitly with `regional_affinity=True` when
the injected transport can reach the public regional hosts.

Pass `base_url=` for a custom inference endpoint, such as a self-hosted gateway.
`base_url` controls only inference-plane calls: chat completions, messages,
responses, response input-token counting, embeddings, and attestation. Catalog,
account, billing, broadcast, and OAuth calls use `control_base_url` instead,
defaulting to `https://trustedrouter.com/v1`:

```python
client = TrustedRouter(
    api_key="sk-tr-v1-...",
    base_url="https://inference.internal/v1",
    control_base_url="https://control.internal/v1",
)
```

Overriding `base_url` no longer changes `models()`, `providers()`, `regions()`,
`credits()`, `activity()`, billing checkout, auth, OAuth, or broadcast calls.

### Alias domains

The regions above all live under one name on one DNS provider, and the domain
sits above every cloud behind it. A zone that stops answering, a registrar
lock, or a resolver handing out a stale record takes the API down no matter how
many regions are healthy.

`api.allyrouter.com` and `api.uptimerouter.com` are exact aliases of
`api.trustedrouter.com`, on separate domains served by separate DNS providers,
resolving to the same attested enclaves. They sit at the end of the candidate
list, after the regional gateways, so a healthy deployment never touches them.
Nothing to configure — it is on by default.

Failover changes host only on connection failures and on `502`, `503`, or
`504`. A `500` means a server received and processed the request. You are not
charged twice for it — authorization is idempotent per `Idempotency-Key` and
settlement happens once — but the work would run a second time, so the answer
could differ and TrustedRouter pays the provider again. A 500 is retried on the
same host.

Aliases are used only for the default `base_url`. A custom one — a private
deployment, a test server, a regional pin — is never rewritten. Pass
`regional_failover=False` to keep every attempt on a single host.

## Typed errors

Every HTTP failure raises a typed subclass of `TrustedRouterError` so callers
can discriminate without inspecting status codes. The sealed batch calls are
the exception: what goes wrong with a batch raises an error of a family of its
own, `SealedBatchError` in `trustedrouter.batches`, which `except
TrustedRouterError` does not catch (see
[Managed encrypted batches](#managed-encrypted-batches)). Neither family
holds `AttestationVerificationError`: a call for a model that needs an
image-pinned `gateway_policy` raises it when the client has none, sealed or not.

```python
import logging
import time

log = logging.getLogger(__name__)

from trustedrouter import (
    TrustedRouter, AuthenticationError, RateLimitError,
    BadRequestError, EndpointNotSupportedError, NotFoundError, InternalError,
)

try:
    client.chat_completions(messages=[{"role": "user", "content": "hello"}])
except RateLimitError as e:
    time.sleep(e.retry_after or 5)        # honors Retry-After header
except AuthenticationError:
    refresh_key()
except BadRequestError as e:
    log.warning("bad request: %s", e)
except EndpointNotSupportedError:
    disable_optional_feature()
except InternalError:
    pass                                   # auto-retried; still failing
```

All subclasses inherit from `TrustedRouterError`, so existing
`except TrustedRouterError` blocks keep working.

Every error also exposes `layer`, `source`, `provider`, and `request_id` when
the server supplies them. These fields distinguish routing failures from
provider errors without requiring callers to parse the message string.

## Automatic retries

By default the client retries `429` and `5xx` responses up to **2 times**
with exponential backoff + jitter (capped at 30s, honors `Retry-After`).
Disable with `max_retries=0`:

```python
client = TrustedRouter(api_key="...", max_retries=0)   # raise immediately on transient
```

The sealed batch calls do not follow these settings: they send again by rules
of their own, within the `timeout` of the call (see
[Managed encrypted batches](#managed-encrypted-batches)).

Typed inference and control-plane mutation helpers mint one idempotency key at
the logical call boundary and reuse it unchanged for every retry. The generic
`client.request(...)` escape hatch deliberately does not guess whether an
arbitrary write is idempotent: pass `idempotency_key=` explicitly if an unsafe
method such as `POST` should be replayed after an ambiguous transport failure
or an ordinary retryable status. A failure known to happen before any bytes
were sent remains safe to retry without a key.

## Telemetry

TrustedRouter reports content-free client reliability telemetry by default when
both inference and control use TrustedRouter hosts, so failures in DNS, TLS,
connection setup, and broken streams can be measured even when the server never
sees the request. Exact minute counters describe outcomes and bounded latency
histograms, while sampled diagnostics describe closed-enum attempt, retry,
failover, timeout, SDK, runtime, OS, and architecture fields. Delivery runs on a
separate daemon thread and HTTP client, retains counters for up to 24 hours and
512 KiB through outages, sends one bounded batch at a time, and never delays or
retries an inference request.

Disable both telemetry delivery and the `x-tr-client` header with
`TrustedRouter(..., telemetry=False)`, `TRUSTEDROUTER_TELEMETRY=0`, or
`DO_NOT_TRACK=1`; custom inference or control hosts default to disabled. Set
`TRUSTEDROUTER_TELEMETRY_DEBUG=1` to echo the exact outbound batch JSON to
stderr, and use `telemetry_sample_rate=` to lower or raise random sampling of
otherwise healthy first-attempt calls. See the complete disclosure at
[trustedrouter.com/docs/telemetry](https://trustedrouter.com/docs/telemetry).

Telemetry never sends prompts, completions, message text, workspace/key/user/
session IDs, IP addresses, or hostnames of custom endpoints.

## Per-call extras

Every chat method (and `request()` for ad-hoc paths) accepts:

| kwarg | use |
|---|---|
| `api_key=` | override the instance bearer for this call only (threadsafe — used by validate_bearer) |
| `extra_headers=` | dict of headers to merge in (trace IDs, custom routing) |
| `workspace_id=` | sets `X-TrustedRouter-Workspace` for workspace-scoped management calls |
| `idempotency_key=` | supplies the replay key; typed mutations auto-mint one when omitted, while generic `request()` does not |
| `timeout=` | override the client-level timeout for this call |

Without a `timeout`, to the call or to the client, a call may wait two minutes for the next bytes.
`messages()` and `responses()` are not streamed: nothing arrives before the answer is complete, and the
gateway allows an answer an hour. So they may wait an hour. `chat_completions()` reads a stream for you, and
a long answer needs no longer timeout there. `fusion()` allows ten minutes of silence, whatever the client's
timeout is, unless the call has one.

The limit is for each attempt. `timeout=None` in a call is the same as none given (but `fusion(timeout=None)`
takes the client's); with `httpx.Timeout(None)` an answer may take as long as it likes. An `httpx` client that you pass in keeps its own timeouts for the calls that go over it. With a
`gateway_policy`, inference goes over a connection of the SDK's own.

```python
client.billing_checkout(
    amount=25,
    payment_method="stablecoin",
    idempotency_key=f"checkout-{user_id}-{order_id}",   # never double-charge
)
```

## Sign in with TrustedRouter

Let users "bring their own TrustedRouter account" instead of pasting a key:
the OpenRouter-style OAuth **PKCE** flow mints a user-scoped key so LLM calls
are billed to *that user's* credits. `create_oauth_authorization(...)` builds
the authorize URL and returns the `code_verifier` + `state` to keep across the
redirect; `exchange_oauth_key(...)` swaps the returned `code` for the delegated
key + verified identity. Async variants (`exchange_oauth_key_async`,
`fetch_userinfo_async`) mirror these. OAuth helpers default to the control API
origin (`https://trustedrouter.com/v1`).

```python
from trustedrouter import create_oauth_authorization, exchange_oauth_key, fetch_userinfo

# 1. sign-in: keep auth.code_verifier + auth.state in the user's session
auth = create_oauth_authorization(
    callback_url="https://myapp.com/auth/callback",
    key_label="My App", limit="5", usage_limit_type="monthly",
)
redirect_to(auth.url)

# 2. in /auth/callback (verify state == saved state first)
token = exchange_oauth_key(code=request.args["code"], code_verifier=saved_verifier)
store_for_user(token.key, token.identity)        # sk-tr-v1-… + {sub, email, …}

# 3. anytime
who = fetch_userinfo(api_key=token.key)          # {sub, email, …}
```

Full flow, endpoints, and security notes:
[Sign in with TrustedRouter](https://github.com/Lore-Hex/quill-router/blob/main/docs/sign-in-with-trustedrouter.md).

## Attestation verification (the differentiator)

On the GCP gateway, the `/attestation` endpoint mints a Google-signed JWT
that commits to the workload image digest, image reference, your nonce, the
TLS leaf cert SHA-256, and the TLS exporter of the session that asked for it.
Verifying it proves the token came from the exact build the trust page
advertises. How much it proves about *your connection* depends on what you can
check, and every result says which with `binding`:

| `binding` | Verifier | What a pass adds to the token checks |
|---|---|---|
| `"tls-exporter"` | `verify_gateway_session()` from `trustedrouter.session` | The token was minted inside your own TLS session, and that pinned connection is returned for your requests. |
| `"tls-cert"` | `verify_gateway_attestation()` with `tls_cert_der` | The token commits to the certificate your connection presented. |
| `"none"` | `verify_gateway_attestation_document()` | Nothing about your connection. With your fresh nonce, a pinned build answered just now. |

The token checks are the same in all three: Google's RS256 signature, issuer,
audience, expiry, production Confidential Space claims (debug off, Secure
Boot, confidential hardware), and the image digest/reference pins from the
trust release.

`httpx` does not expose the TLS connection, so with the regular client you
verify the document:

```python
import secrets

from trustedrouter import TrustedRouter
from trustedrouter.attestation import (
    policy_from_trust_release, verify_gateway_attestation_document,
)

policy = policy_from_trust_release()       # pulls the live trust release
nonce_hex = secrets.token_hex(32)
with TrustedRouter(api_key="sk-tr-v1-...") as client:
    jwt = client.attestation(nonce_hex=nonce_hex)  # GET /attestation?nonce=...

attestation = verify_gateway_attestation_document(jwt, policy=policy, nonce_hex=nonce_hex)
print(attestation.binding)       # "none"
print(attestation.image_digest)  # a digest the trust release pins
```

`verify_gateway_attestation_document()` requires a fresh nonce of 16 to 64
random bytes (as hex) and requires it in the token's `eat_nonce`, so a stored
token cannot be replayed at you. Its result has no `cert_sha256`: the token
names no certificate as your connection's. `cert_sha256_candidates` lists the
SHA-256-shaped values the token commits to besides your nonce; the gateway's
leaf certificate hash is one of them. If you hold the DER certificate of your
connection, pass it to `verify_gateway_attestation(jwt, policy=policy,
nonce_hex=nonce_hex, tls_cert_der=...)` instead, which checks it and reports
`binding="tls-cert"`.

`verify_gateway_attestation()` keeps its behaviour: it requires a certificate
binding, and because live tokens carry the certificate hash only as an
`eat_nonce` entry, it raises without `tls_cert_der`, naming the document-only
verifier in the error.

Both raise `AttestationVerificationError` on any failure: bad signature,
expired JWT, wrong issuer, audience mismatch, image_digest mismatch,
image_reference mismatch, missing nonce echo, or TLS cert mismatch. Neither
returns falsey for a failed verification.

A document check shows that the gateway is serving a published build right
now. It does not show that your other requests reach that gateway, and it says
nothing about the model providers the gateway routes to. To prove a live TLS
exporter and a same-socket follow-up challenge, use `verify_gateway_session()`
or `trustedrouter attest --session`; a certificate from a separate connection
does not establish that binding.

This codepath needs `cryptography`; install with
`pip install 'trustedrouter[attestation]'`.

**AWS Nitro.** Pin the reviewed EIF's non-debug PCR0 from your release approval.
The verifier checks the raw COSE signature against AWS Nitro Root-G1, certificate
chain, challenge, TLS leaf/key and current TLS 1.3 exporter before inference.
It does not accept a GCP JWT in place of Nitro evidence. This is evidence for
the gateway enclave, not for a downstream provider's GPU.

```python
import os
from trustedrouter import TrustedRouter
from trustedrouter.attestation import AttestationPolicy

policy = AttestationPolicy(expected_nitro_pcr0s=(os.environ["APPROVED_AWS_PCR0"],))
with TrustedRouter(api_key=os.environ["TR_API_KEY"],
                   base_url="https://api-aws.trustedrouter.com/v1",
                   gateway_policy=policy) as client:
    pass  # Inference requests use the verified connection.
```

**Signed GCP policy.** Install `trustedrouter[attestation,provenance]` and use
`policy_from_signed_gcp_release` instead of the unsigned trust-release helper.
Fetch [the policy](https://trust.trustedrouter.com/gcp/stage-d-accepted.json)
and [its Sigstore bundle](https://trust.trustedrouter.com/gcp/stage-d-accepted.json.bundle).
Obtain the policy SHA-256 and the approved image digest independently, for example
from your reviewed deployment configuration. Do not calculate your trusted pins
from those same downloads.

```python
import os
from pathlib import Path
from trustedrouter.attestation import policy_from_signed_gcp_release

policy = policy_from_signed_gcp_release(
    Path("stage-d-accepted.json").read_bytes(), Path("stage-d-accepted.json.bundle").read_bytes(),
    expected_policy_sha256=os.environ["APPROVED_POLICY_SHA256"],
    expected_image_digest=os.environ["APPROVED_GCP_IMAGE_DIGEST"],
)
```

This verifies the release workflow's identity, signature and transparency-log
proof, then pins **only** the chosen image. It does not independently rebuild
the image or verify a raw GCP hardware quote. Rotate both pins through your
release process; an immutable checkpoint alone does not discover revocations.

## Receipt verification

Receipt verification pins the signed issuer and, by default, requires the exact
request and response bytes so a valid signature cannot be mistaken for proof
about different traffic:

```python
from trustedrouter import verify_receipt

claims = verify_receipt(
    receipt_jws,
    expected_issuer="https://api.trustedrouter.com",
    request_body=serialized_request,
    response_body=response_bytes,
    expected_nonce=request_nonce,
)
```

For deliberate signature-only inspection, pass `require_bindings=False`. For
compact receipts whose pinned attestation document is unavailable, separately
pass `require_attestation=False`; both escape hatches must be explicit.

## Managed encrypted batches

Sealed batches are end-to-end encrypted. The SDK encrypts each request on your
machine. The gateway's attested enclave sends it, encrypted, to a confidential
provider, and each answer comes back encrypted to a key that only you hold.

Encrypted batches cover the gateway's four batch endpoints: `/v1/chat/completions`,
`/v1/responses`, `/v1/messages` and `/v1/embeddings`. The first three also take
[sealed Pool orders](#sealed-pool-orders). While the gateway does not take sealed
batches from your account, `create` says so: `SealedBatchesNotTakenError` on the
first attempt of the call that seals the body, and `SealedCreateUncertainError` on
any later attempt and for a stored body, which another instance may have taken
before.

Every batch says how it is protected, in its `sealed` field:

- `sealed: true`: created sealed; its answers are sealed to the customer. Each
  request is encrypted on your machine to the gateway's sealing key. The checks
  below establish that when the key's attestation token was minted, an enclave
  running an image on the signed custody list held the key's private half. Each
  answer comes back signed by the key's epoch and encrypted to a result key: one
  the SDK makes on your machine, or one you pass in as `result_key=` and keep
  elsewhere. Its public half goes to the gateway in the batch's header; its
  private half is never sent.
- `sealed: false`: an unsealed batch, encrypted at rest using the cloud key service.
- `provider_native: true`: an unsealed batch that was uploaded to a model
  provider as a file to get the provider's batch price. Never set on a sealed
  batch.

**By default, each sealed request goes to a confidential provider.** It runs the model
on verified hardware and keeps nothing. The
[model list](https://trustedrouter.com/models?filter=confidential) shows which models
have one. If none of them can run a request's model, that request's answer is an
error, and nothing is charged for it. For now, Privatemode gets no sealed request, and
NEAR AI gets none for GLM 5.3 Flash.

To allow other providers, set `provider.min_privacy` in the request's body:
`"provider": {"min_privacy": "zdr"}` allows any that keeps nothing, and `"open"` in
its place allows any at all. If a request goes to a provider that is not confidential,
that provider sees the request and its answer, and TrustedRouter may be able to see
them through its account with that provider. An embeddings request may set no other
provider preference, and a sealed Pool order takes none.

Sealed batches need the extra `sealed`: `pip install "trustedrouter[sealed]"`.

```python
def run_a_sealed_batch(client: TrustedRouter) -> None:
    job = client.batches.create(
        endpoint="/v1/chat/completions",
        model="meta-llama/llama-3.3-70b-instruct",
        requests=[{"custom_id": "a", "body": {"messages": [{"role": "user", "content": "hi"}]}}],
        job_file="orders-2026-12.sealed.json",  # the job is kept here
    )
    job.wait(timeout=26 * 3600)  # up to 25 hours for the job, and time to poll
    for result in job.results():  # verified and opened, in request order
        print(result.custom_id, result.response, result.error)
    job = client.batches.open("orders-2026-12.sealed.json")  # later, in another process
```

**The job file is the job.** `create` writes it, and the sealed body beside it
(`orders-2026-12.sealed.body`), before it sends the batch (only the sealing key and the
evidence for it are fetched earlier). For a result key the SDK made, it holds the key's
private seed in the clear: whoever has the file can read the answers, and without it
nobody can. Keep it where your secrets live; the SDK never prints the seed and never
puts it in an error or a log line. For a key you pass in as `result_key=`, the job file
keeps only its name and public half, and whoever holds its private half can read the
answers. The job file also lists your custom ids in plain text, unless you pass
`keep_custom_ids=False`. On Linux and macOS both files are readable by you only (mode
0600). Windows does not keep that mode: there they take the access rules of their
folder, so keep them in a folder only you can read. If a process ends while it writes or
changes them, or a temporary file cannot be removed, one can stay beside the two.
`.orders-2026-12.sealed.json.<hex>.tmp` can hold all that the job file holds, the seed
too: when you remove a job file to be rid of its seed, look for such a file as well.

What each call checks before it returns anything:

- `create` returns the job once something that the key's epoch signed for
  the batch verifies (its receipt, as a rule); the job file then says
  `accepted`.
- `refresh()` of a running job returns its `status` and `request_counts` as
  the gateway says them: they are not signed, and nothing checks them (its
  `summary` is `None`). When the job file holds no receipt yet, the receipt
  that the read carries is checked (`receipt_verified`). Once the job has
  ended, the signed final summary is checked, and `status` is the summary's.
  The outer `request_counts` remains unchecked. Use `summary.count`,
  `summary.completed` and `summary.failed` for verified counts.
- `wait()` refreshes until a final summary verifies, and returns that status
  (`status.summary` is the summary). Once a job has ended, every read of it
  brings the whole set of answers, but `refresh()` and `wait()` open none of
  them and do not say whether the set is complete.
- `results()` yields nothing until the summary and the whole set of answers
  have passed their checks; each answer is opened as it is yielded.
- `partial_results()` is kept for compatibility. The gateway serves complete
  results only, so iterating it raises: `SealedFormatError` (`read_answer`)
  while the job runs, `SealedBatchReadError` (`not_partial`) once it has ended.
  Neither says that the sealing key was lost; only `outcome == "key_lost"` does.

A create whose outcome is not known (no answer, an answer that cannot be
read, a `429` or `5xx`, an unknown key) is sent again, the same bytes, while
another attempt fits in `timeout` seconds; the SDK never seals the same requests
a second time by itself. A sealed call's `timeout` bounds when an attempt may
start: the first is always made, and none starts once that time is over. An
attempt starts when the SDK decides on it, just before it builds the request: what
your own code does from then on (a slow hook, say) belongs to the attempt. The time
does not cut short an attempt under way, which has your HTTP client's own timeouts.
A call that has to wait longer for its next attempt than the time left ends at
once, before its time is over, and says that no further attempt fits. The time
runs on a clock that setting the machine's time of day does not move. One more read
can follow the last answer: after a signed refusal, to look for proof that the
batch was accepted all the same, and for a job made with `replaces=`, to look
at the job it replaces. A create's time starts when the body is first sent; the
checks of the sealing key come before that, with limits of their own (below).
Between attempts the SDK makes pauses of its own, which grow to 30 seconds (to
60 between the reads of `wait()`). A create is sent again after a `429` or any
`5xx`, and a read or a delete is made again after a `429`, `502`, `503` or `504`.
Such an answer, or a running job's, can ask for a longer pause, up to 60 seconds:
in `retry-after-ms`, or, without a usable one, in `Retry-After`, as a number (a date
is not used). The hint of any other answer is not used either. The client's
`max_retries` does not count these attempts.

Every attempt of a create, and a read that it makes for proof that the batch was
accepted, goes with the API key the call began with, the one the batch's owner is
hashed from, and without your HTTP client's own authentication. Before each of them
the SDK looks at the client's key: when it has changed, nothing more is sent
(`reason == "api_key_changed"`). Any other read, or a delete, goes with the key that
the client has then, or with your HTTP client's authentication when it has one. If a
create's outcome stays unknown, `SealedCreateUncertainError` says that the batch may exist; run
`create(job_file=...)` alone to send the stored body again (the bytes sealed
before, with no new fetch or check of the sealing key), `refresh()` the job,
or seal the requests again with `replaces=` naming the old job file, knowing
that a second batch may then run and be charged beside the first.
`replaces=` names only a job file whose batch is not known to be accepted.
After preparing the new body in temporary storage, the SDK reads the old
file again. If the file now holds another job, cannot be read, or records
that the batch was accepted, the SDK stops before publishing the new job files
or sending the request. Any other change (a refusal recorded meanwhile, say)
does not stop it. Another process can still send the old job between this check
and submission.

Errors use recognized codes and map unfamiliar ones to `unknown_code`.
An authenticated validation error may include the decrypted rule and
message for the rejected request. Treat these details as private. HTTP
and parser errors omit the original exception, request and response.

A response hook on your HTTP client that raises for a status
(`response.raise_for_status()`) runs before the SDK can read the answer. Unless
the answer's body was there already, the SDK then goes by the status alone. The
gateway's own reason, such as a refused request, a lost sealing key or a closed
read window, is in the body and is not known; where it would have decided what
the error says, the error says that the body could not be read. After such an
error from `create`, the same bytes can be sent from the job file by a client
without the hook (but after a `SealingKeyError` there is no job file: nothing was
sealed). What a hook raises counts only for the very request that the SDK made;
for any other, such as one of the hook's own or one that your client's
authentication built in place of the SDK's, it is no answer. Leave such hooks off
the client that you use for sealed batches. The answer to a batch request counts while
that request names the method and the URL it was sent to, whatever its query and
fragment: a hook that hides more of a URL from a log does that on a copy.

Give sealed batches an HTTP client that sends each request once. The SDK cannot see
what a hook or a transport of your own sends again, so what it says of a create is
about its own attempts alone. An authentication that builds a
read's request anew should hand on the request's `extensions`, by which the SDK
puts its own headers right.

What a read is answered depends on the gateway, and the SDK reports each
answer as it comes. While the gateway keeps a finished batch, `results()`
checks and opens its answers. `410 batch_expired` says that the gateway no
longer serves them (`SealedBatchReadError` with `outcome == "expired"`), and
`410 batch_deleted` that they were deleted (`"deleted"`). A `404` says that
the gateway has no such batch, as a read is answered once storage has removed
it (`"not_found"`). On a read's 404, `proof_of_acceptance` is true when the file
still holds the epoch's signed receipt. A verified summary or answer can
also establish acceptance. The file records that state without saving the
summary or answer. A 404 does not undo acceptance.

**Save finished results before the deadline.** The read window is 28 days, or 25
for a Pool order, and starts at `ended_at` in the signed final summary. At or
after the cutoff, the gateway returns `410 batch_expired` while the summary is
present. Once the summary is gone, neither status nor results are guaranteed. Each
stored object becomes eligible for removal 30 days after its own write. Removal
time can vary.
The gateway serves complete results only and has no owner deletion operation.

**If you receive `410 sealing_key_lost`**, keep the job file and any saved
body private. As the owner, contact support with the batch ID to request
a refund of all charges for the lost job. Do not send the files. If the
loss is confirmed and you still need results, submit a new batch with a
new job file. The SDK does not resubmit automatically after this error.

**If a charged item has an error answer**, the owner can request a refund
for that item by giving support the batch ID and the item index.

Where the installed `cryptography` has ML-KEM-768, the SDK seals with the X-Wing
suite; otherwise it uses X25519, which loses the protection against a later
quantum computer for that batch, and nothing else. The optional
`trustedrouter[sealed]` extra requires `cryptography>=47.0.0` and includes the
Sigstore verifier. X-Wing also requires ML-KEM-768 support in the installed
cryptographic backend.

A new `create` (one that seals) gets the sealing key from the API host and
checks it before it seals anything:

1. The answer of `GET /sealing-key`, read as it arrives: at most 2 MiB as
   sent and 1 MiB once decoded. The `GET` asks only for the codings this
   check reads (identity, gzip or deflate). A status other than 200 is
   refused with its number alone. If a client you pass in reads the body
   before the SDK does (a response hook, say), the size as sent can no
   longer be checked; the decoded limit still applies.
2. The attestation token, with Google's key set, fetched from Google.
3. The token's binding of the key document: its nonce is the binding of the
   document's exact bytes.
4. A custody list. Both trust hosts (`trust.trustedrouter.com` and its mirror
   `trust.quill.lorehex.co`) are asked for their list and its Sigstore
   bundle. At least one host's list must verify against that same host's
   bundle, and the newest list that verifies and is within its times is
   used. Every list that verifies and meets the rules that no reading of
   the clock changes is kept for the decision below.
5. The list authorizes the image that the token attests.
6. The epoch's seal window, with a minute to spare.

Together, checks 3 and 5 establish that when the token was minted, an enclave
running an image on the list held the key's private half.

`create` prepares everything that can wait before the `GET`: it opens the
body file, draws the batch's seal ID and the seed of the result key it makes
(or reads the one you pass in) and serializes the requests. Once the checks
pass, it decides once more, at a fresh reading of the clock, and encapsulates
to the epoch's key in the same hold of a lock, with nothing that can wait in
between. The token and the list must still be within their times. The list
must still be the newest of those the check kept that are within their times
then (a list issued more than 5 minutes ahead of the check's clock can be
within its times by the decision), and the newest this process has accepted;
the Sigstore root that verified it must still be the one in use. The seal
window must still have its minute to spare. Once the encapsulation returns,
the clock is read again and the same rules are applied once more. If a rule
fails, the SDK discards the encapsulation. Conflicting custody lists with the
same issue time end the call immediately. For other failures at either
decision, the SDK retries the key step once from the `GET`. When both checks
pass, the SDK releases the lock, seals the request body and writes the files.
It makes no further checks of the evidence for that seal.

The Sigstore root comes from sigstore-python's own TUF update, which has its
own HTTP client and cache. A refresh is due 12 hours after one that
succeeded, or 10 minutes after one that failed, and runs at the next check
once it is due. Until a refresh succeeds, the root packaged with sigstore is
used. When a list does not verify under a root that may be outdated, the
refusal says so.

Google's key set and the trust hosts' lists and bundles are fetched with an
HTTP client of their own (the `GET /sealing-key` goes through your client, and
the TUF update through sigstore-python's). That client takes no proxy, CA
bundle or TLS key log from the environment (`SSLKEYLOGFILE` included), follows
no redirect, sends no credential or cookie, and keeps no connection open
between fetches; if it cannot be made, check 2 refuses. Each of its fetches
has 10 seconds in all, from the name lookup, through each address tried and
the TLS handshake, to the end of the body. A name lookup cannot be
interrupted, so it runs on a helper thread that the fetch stops waiting for
at its deadline (also when the lookup has answered and its thread has yet to
end), and a late answer is dropped; at most eight run at once, and past that
a fetch gets no answer. The async client runs the readiness check, the key
checks and the final decision on worker threads. When the call is cancelled,
or the event loop ends with it running, the check stops at its next wait (a
connect under way first ends, within the fetch's 10 seconds), before any
later fetch or refresh (a TUF update already under way runs to its end), and
the call returns only once the worker thread has returned. A refresh is
recorded only once its root is in use. In a forked process the checker opens
its own connections and keeps the newest list it had accepted.

The `GET /sealing-key` through your client carries no credential, none of
your client's default query parameters, and only its own Accept-Encoding.
Your client's default authentication does not run on a create's `POST` either,
which carries the one API key of the call. It is looked at once more right
before it is sent, after the request hooks your client had when the SDK was
given it: it goes out only to the batch route's scheme, host, port and path,
with that key. When your own HTTP client sends it, that
client's default query parameters stay on it, as on any other call of the SDK. A
client with a `gateway_policy` sends its batch requests on the SDK's own verified
connection instead, where none of your HTTP client's defaults or hooks apply.
What the HTTP libraries log is yours to set: httpx, for one, logs each
request's method and URL at the INFO level of the `httpx` logger.

Unless every check passes, `create` raises `SealingKeyError`, naming the check:
no request is sealed, neither file gets its name, and no batch is sent. An empty
temporary file can stay when it cannot be removed. When the Sigstore verifier is
unavailable (sigstore is not installed), it refuses before any fetch.

```python
from trustedrouter.batches import SealingKeyError

try:
    client.batches.create(
        endpoint="/v1/chat/completions",
        model="meta-llama/llama-3.3-70b-instruct",
        requests=[{"custom_id": "a", "body": {"messages": [{"role": "user", "content": "hi"}]}}],
        job_file="orders-2027-01.sealed.json",
    )
except SealingKeyError as exc:
    print(exc.step, exc.reason)  # 4 sigstore_missing when the Sigstore verifier is unavailable
```

A gateway that takes no sealed creates from your account (the switch its design
calls `sealedCreateMode`) answers one as an unknown field, which `create`
reports as `SealedBatchesNotTakenError` when it was the call's first sending of a
new body: that sending created nothing. Keep the job file all the same when anything
else may have sent the body (another call with the job file, or a hook or a transport
that sends a request again): a batch that another instance took is read with that
file. When another call has recorded meanwhile that the batch was accepted, `create`
returns it. To a stored body, or to any later attempt of the call, the same
answer says only that one instance does not take them, so `create` reports
`SealedCreateUncertainError`. Both errors leave the two files as they are. For now
the gateway takes no sealed batch for an orchestration model, such as Fusion, an
advisor or Polyphemus (`sealed_model_unavailable`). An item whose body asks for such
a model or tool, or for web search, fails and is not charged (in a Pool order,
`create` refuses the batch).

Unsealed batches use the plain batch API, and are protected differently: they
are encrypted at rest using the cloud key service, and their answers are not
sealed to you. The `sealed` and `provider_native` fields of a batch object say
which kind it is (above).

```python
def run_an_unsealed_batch(client: TrustedRouter) -> None:
    batch = client.batches.create_unsealed(
        endpoint="/v1/chat/completions",
        model="meta-llama/llama-3.3-70b-instruct",
        requests=[{"custom_id": "a", "body": {"messages": [{"role": "user", "content": "hi"}]}}],
    )
    print(client.batches.retrieve_unsealed(batch["id"]))
```

### Sealed Pool orders

With a `pool`, a sealed batch is an end-to-end encrypted order in TrustedRouter's
Pool: it waits for capacity at your price, and runs on confidential providers only. The
[Pool page](https://trustedrouter.com/docs/pool#sealed-pool) has all the terms, and
says what a Pool batch may contain. For a request that it may not contain, `create`
refuses the whole batch. If the signed detail can be opened, that is a
`SealedRequestRejectedError` with the request's `index`. An external result key has to
be passed again for that when a stored body is sent.

```python
def run_a_sealed_pool_order(client: TrustedRouter) -> None:
    job = client.batches.create(
        endpoint="/v1/chat/completions",  # or /v1/responses, or /v1/messages
        model="professional",  # the grade: advanced, professional or efficient
        pool={"max_price": "85%", "finish_within": "4h", "on_deadline": "cancel"},
        requests=[{"custom_id": "a", "body": {
            "messages": [{"role": "user", "content": "hi"}], "max_tokens": 512}}],
        job_file="summary.sealed.json",
    )
    ended = job.wait(timeout=30 * 3600)  # it runs for at most 4 + 25 hours
    print(ended.status, ended.summary.usage["cost_microdollars"])
    for result in job.results():  # each has a response or an error
        print(result.custom_id, result.response, result.error)
```

For now the gateway takes these terms. The SDK sends them as you give them:

- `max_price` is a percentage from `"0.01%"` to `"10000%"`.
- `finish_within` is from 60 seconds to three days (`"90s"` or `"3d"`, say), and not
  `"instant"`. It counts from when the order is placed, which can be up to an hour
  after the create.
- `on_deadline` has to be given, as `"cancel"`. Left out, it means `"spot"`, which a
  sealed order cannot have. At the deadline the gateway asks for the order to be
  cancelled, and nothing runs at the ordinary price. What was matched before the order
  closed can still run and be charged.
- `min_privacy` is `"confidential"`, or left out.

A `pool` without a valid form (no `max_price`, an unknown term or an empty value, say)
raises `SealedFormatError` before anything is sealed or sent. A term that the gateway
does not take raises `SealedCreateError`, whose `param` names it (`pool.on_deadline`,
say). The terms are part of what was sealed: to change one, create a new batch with a
new job file.

When `reason` is `sealed_pool_unavailable` and `param` is `pool`, the gateway instance
that answered takes no sealed Pool orders from your account now. If the job file already
has an acceptance, `create` returns the job instead. If the SDK knows that the body may
have been sent before, the error is a `SealedCreateUncertainError`: the earlier sending
may have been accepted, so `refresh()` the job first, once no other call is working on
its job file. (When `reason` is `bad_request`, `pool` is about the form of the block.)

With an active API key, and unless the sealing key or an answer was lost or the time for
reading is over, `wait()` returns whichever way the order ends, and `results()` has a
signed answer for every request:

- `completed`: every request has its answer, which can still be an error.
- `expired`: when the job was ended, at least one request had no kept answer. Each of
  these gets the error `batch_item_not_run`. A request that was never matched is not
  charged. In rare cases a request ran and was charged, and its answer was lost: a
  charge can then be given back (below).
- `failed`: the gateway recorded a refusal, and every request gets the code of that
  refusal: `pool_insufficient_balance` if it was for too little credit,
  `key_window_limit_exceeded` if it was for a daily, weekly or monthly limit of the
  key, `key_limit_exceeded` if it was for the key's total limit, and `pool_key_capped`
  if Pool could not hold orders against the key's limits at that time. `create` checks
  none of these. The daily, weekly and monthly limits are checked before the total
  one, so you get their code even if the hold is above what is left of both. If the
  gateway first records that the time to place the order is over (one hour from the
  create, or `finish_within` if that is shorter), the job ends as `expired`. None of
  this costs anything.

An order runs for at most `finish_within` and 25 hours, counted from the create. The
summary normally comes right after the order's end, and later if the gateway was
interrupted. When `wait()` times out, call it again on the same job.

To try again, seal only the requests that you still need, as a new batch with a new
job file. What was charged already can be charged again.

The worst case at your `max_price` is held from your credits when the order is
placed. You are charged for the tokens that ran, at the price of the round that ran
them, and the rest of the hold is released when the order is final. Disabling the
API key does not cancel an order, but `refresh()`, `wait()` and `results()` can then
fail.

[What stays visible](https://trustedrouter.com/docs/batch#sealed-batches) to
TrustedRouter is as for every sealed batch. Besides that, the exchange, which matches
the orders, sees the grade, your `max_price` and `finish_within`, and for each
request the length of its body in bytes and its output cap. It never sees the
requests. For now, Privatemode gets none.

Save the results early. Reading ends 25 days after `ended_at`, and `ended_at` can lie
before you could first read them.

Within a year after the create, the workspace's owner can ask support to give a charge
back as credit, which comes once the order is final. If a request that was charged has
an error as its answer, send the batch ID and the `index` of every request whose answer
is an error. Pool does not charge each request by itself, so the amount is agreed with
you. If the results could not be read in the time for reading, because the sealing key
was lost, an answer is gone for good, or the results came only when that time was over,
the batch ID is enough, and the whole charge is given back. One read that broke off does
not show that an answer is gone. Never send the job file, a key or any content.

## Bring your own httpx client

Pass `client=` if you need a custom transport (cert pinning, retries you
manage, observability hooks). The SDK won't close it on `aclose()`:

```python
import httpx
from trustedrouter import AsyncTrustedRouter

my_client = httpx.AsyncClient(
    timeout=30.0,
    event_hooks={"response": [my_cert_pin_hook]},
)
sdk = AsyncTrustedRouter(api_key="...", client=my_client)
# ...use sdk...
await sdk.aclose()        # no-op for caller-owned clients
await my_client.aclose()  # caller still owns lifecycle
```

This is exactly how the [Quill device](https://github.com/Lore-Hex/quill)
wraps the SDK so it can pin Quill Cloud's self-signed leaf cert via an
httpx event hook, while delegating chat streaming to the SDK.

## CLI

The package includes the official `trustedrouter` CLI for developers, coding
agents, CI jobs, and gateway diagnostics. Install it into an isolated tool
environment, or use the console script from your existing SDK environment:

```bash
pipx install trustedrouter
# or: uv tool install trustedrouter
# or: pip install trustedrouter
```

Authentication comes from `TRUSTEDROUTER_API_KEY`, with `TR_API_KEY` retained
as a backwards-compatible fallback. Agents can also set
`TRUSTEDROUTER_BASE_URL` (or legacy `TR_BASE_URL`),
`TRUSTEDROUTER_CONTROL_BASE_URL`, and `TRUSTEDROUTER_WORKSPACE_ID` without
putting configuration on the process command line:

```bash
export TRUSTEDROUTER_API_KEY=sk-tr-v1-...

trustedrouter chat "hello"                 # one-shot completion
echo "summarize this" | trustedrouter chat # prompt from stdin
trustedrouter chat - < prompt.txt           # explicit stdin marker
trustedrouter chat --stream "long answer"  # token-by-token
trustedrouter regions                      # list deployed regions
trustedrouter providers                    # list provider catalog
trustedrouter models                       # list model catalog
trustedrouter trust                        # show trust release
trustedrouter attest                       # raw attestation JWT bytes
trustedrouter attest --verify              # fresh nonce + verify the document
trustedrouter attest --session             # prove live same-socket TLS binding
trustedrouter --version
```

The raw `attest` command is available in the base install. Install
`trustedrouter[attestation]` to use `attest --verify` or
`attest --session`. `--verify` sends a fresh nonce and checks the document's
signature, workload identity, and nonce echo against the published trust
release; like `verify_gateway_attestation_document()`, it reports
`binding: "none"`. Only `--session` proves the live TLS exporter and performs a
same-socket follow-up challenge. `--connect-ip` is accepted only
with `--session` and must not be empty.

### Offline batch verification

Run `trustedrouter batch inspect JOB` or
`trustedrouter batch verify JOB SAVED_RESPONSE` to read local files without
service calls or edits. `batch inspect` prints `batch_id`, `state`, `count`,
`suite`, and `result_suite` without secrets. `batch verify` checks the signed
summary, the complete index set, and each answer's run, encapsulation length,
and signature against the job file while answers remain encrypted. Keep the
sensitive job file safe and obtain it from a trusted source because these
checks do not establish attestation. Both commands use compact JSON regardless
of `--json`. On success, `verify` prints `verified` as true with `batch_id`,
`status` and `count`. On failure it prints `verified` as false with the failed
`check` number (1–3) or `null` if no check applies. Errors go to stderr in
plain text. Exit codes are `0` for success, `1` for refusal or a file error and
`2` for incorrect usage.

### Agent and JSON contract

Pass `--json` before or after a subcommand. The envelope and JSON error
contract below applies only to commands other than offline `batch inspect` and
`batch verify`. For those other commands, non-streaming successes emit one
compact JSON object on stdout:

```json
{"command":"chat","data":{"id":"chatcmpl-example","choices":[]},"ok":true}
```

For all commands other than `batch inspect` and `batch verify`, errors emit one
compact object on stderr and never mix in usage text:

```json
{"error":{"message":"invalid","status_code":401,"type":"authentication_error"},"ok":false}
```

Typed SDK errors use their cross-runtime snake-case class names, such as
`rate_limit_error` and `internal_error`; non-SDK failures use `runtime_error`.
Attestation successes use `attest`, `attest.verify`, or `attest.session` as the
`command` value so agents can distinguish the three result schemas.

`chat --stream --json` emits JSON Lines: one `chat.delta` record per nonempty
text delta, followed by one terminal `chat.done` record. Plain mode keeps the
original human-readable output. JSON records are UTF-8, key-sorted, and contain
no ANSI formatting, so agents can parse them without checking whether stdout is
a terminal.

```bash
trustedrouter --json models | jq '.data.data[].id'
printf 'hello' | trustedrouter chat --json
trustedrouter chat --stream --json "count to three"
```

Stable process exit codes:

| code | meaning |
|---:|---|
| `0` | command completed successfully |
| `1` | API, network, trust, or other runtime failure |
| `2` | invalid CLI usage or invalid/empty input |
| `3` | missing/rejected/expired authentication, or permission denied |

For stdin prompts, use `-` by itself or omit the positional prompt when stdin
is piped. Combining `-` with positional prompt text is rejected as ambiguous,
and stdin leading/trailing whitespace is preserved. Input must be valid UTF-8
and is capped at 8 MiB before any network request is made. `--retries` must be
at least 0 and `--max-tokens` must be at least 1; invalid values exit 2 before
constructing a client. An explicit `--model` must contain a non-whitespace
model id.

## Other endpoints

```python
client.models()             # OpenAI-shape catalog
client.providers()          # provider list
client.regions()            # deployed regions
client.credits(workspace_id="ws_...")  # current prepaid balance for a workspace
client.activity(since="2026-01-01", limit=50)
client.messages(            # Anthropic-shape, preserves system + content blocks
    model="anthropic/claude-3-5-sonnet",
    messages=[{"role": "user", "content": "hi"}],
    max_tokens=512,
)
client.billing_checkout(amount=25, payment_method="stablecoin", idempotency_key="checkout-order-123")
```

These catalog, account, billing, and broadcast helpers are control-plane calls
and use `control_base_url`, not the inference `base_url`.

`client.embeddings(...)` is present for API compatibility, but the hosted
TrustedRouter route currently raises `EndpointNotSupportedError` instead of
returning fake vectors. Use `client.models()` / `/embeddings/models` to inspect
the future embedding catalog.

For routes the SDK doesn't wrap, drop down to `client.request(...)`:

```python
client.request("GET", "/some/new/route", headers={"x-trace": "abc"})
```

## Roadmap

- **v0.3 (shipped):** typed pydantic response models — every method returns
  a typed model. Migration: replace `resp["k"]` with `resp.k`, or call
  `resp.model_dump()` to get the dict back. Models use `extra="allow"`
  so the gateway can add fields without an SDK release.
- **v0.4 (shipped):** default inference host is
  `https://api.trustedrouter.com/v1`; catalog/account/billing/OAuth/broadcast
  calls use the control plane at `https://trustedrouter.com/v1` with a new
  `control_base_url=` override.
- **v0.x:** Regional failover improvements for the GCP Confidential Space path.

## Contributing

```bash
uv sync --group dev
uv run ruff check .
uv run python scripts/boundary_check.py
uv run mypy
uv run pytest                              # branch-inclusive coverage ≥87%
uv run python scripts/mutation_check.py --jobs 4
uv run python scripts/consumer_mutation_check.py --jobs 4
```

CI runs lint, static checks, tests, and mutation gates on every push to main
and PR. The coverage gate is enforced at 87%. Add tests with new
public surface.

If this SDK helped, please [star TrustedRouter on GitHub](https://github.com/Lore-Hex/quill-router).
