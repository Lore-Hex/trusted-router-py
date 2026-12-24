# Sealed batches: test vectors

Fixed vectors for the byte formats of sealed batches, step 3
(`docs/design/sealed-batches-step-3.md`, Appendix C), for both suites,
managed and Pool, and for step 4's check of the sealing key, its job file
and its tool (`docs/design/sealed-batches-step-4.md`). The gateway's Go
implementation of step 3 has to reproduce them, and the SDKs of step 4 run
them (`docs/design/sealed-batches-step-4.md`, "Test vectors").

They were first written by a second implementation made from the design
documents, `tools/sealed_batch_formats.py`, not from the gateway's code;
where the documents left room, the section "Decisions" below says what was
decided. Every JSON file at the top of this directory is generated from
fixed seeds and fixed randomness:

    python3 tools/sealed_batch_formats.py generate   # rewrite the files
    python3 tools/sealed_batch_formats.py check      # exit 1 if one differs
    python3 -m unittest tools.test_sealed_batch_formats

The test regenerates every file and fails on any difference, and on a JSON
file here that the generator does not make. Do not edit a generated file by
hand: change the generator and regenerate. The test does not take what the
client's checks should conclude from the files: it holds its own table of
which check refuses each case of `answers.json`, and the generator refuses
to write a case that its own client accepts when it should not.

`gateway/pool-job.json` is the one file that the gateway's own code made. A
Go test sends two creates to the gateway's create, lets its worker run the
jobs and reads them, all with stand-ins for the store, the Pool's book and
the provider. In `enclave-go`:

    go test ./internal/batch -run '^TestSharedPoolJobs$'                    # check the file
    go test ./internal/batch -run '^TestSharedPoolJobs$' -update-pool-job   # make new creates and rewrite it

The gateway seals its answers with new randomness each time, so a rewritten
file never has the same bytes. The check reads the file as a client does,
sends the file's creates to the gateway once more, and compares what comes
back with what the file has: every byte but the sealing of the answers and
the signatures over it, the names of the runs, which come from the store, and
the time at which a gateway came to finish the job.

Beyond their own tests, the vectors were checked outside this repository's
CI with Go 1.26.12's standard library: `crypto/hpke` derived the same key
pairs, opened every sealed request, answer and validation detail, and
`crypto/ed25519` verified every signature (and refused the ones that must
not verify).

## Conventions

- A field whose name ends in `_hex` is lower-case hex, one in `_b64` is
  standard base64 with padding. A field named `json` or ending in `_json`,
  and the values of `extra_summaries` and `extra_answers`, hold the exact
  bytes of a JSON object as a string: the object's bytes are the string's
  characters, which are ASCII. `plaintext` fields are UTF-8.
- `epochs.json` holds two test epochs, `epoch` and `other-epoch`, each made
  from a seed and a record as `sealed-batches.md` says under "Epochs":
  HKDF-SHA256 over the record's canonical bytes, then the suites'
  `DeriveKeyPair` and Ed25519's key from a seed. Every other set seals to
  and signs with `epoch`. `signing_key` in a case names one of the two:
  the key the client verifies with, not always the one that signed (a case
  that must not verify pairs a signature with the key it is checked
  under).
  Their derivation agrees with step 1's own vectors
  (`enclave-go/internal/custody/testdata/vectors.json`), which the tests
  check.
- Private keys: X25519's is listed **unclamped**, the 32 bytes that
  `DeriveKeyPair` gives (RFC 9180, 7.1.3), as RFC 9180's vectors list them.
  Go's `PrivateKey.Bytes()` returns it clamped; the public key is the same
  either way. X-Wing's is its 32-byte private key, as Go 1.26's
  `crypto/hpke` takes it (`NewPrivateKey`) and as draft-ietf-hpke-pq's
  vectors list it.
- A result key is `DeriveKeyPair(seed_hex)` of its suite, the form of the
  sealed job file's `private_seed` (step 4).
- Sender randomness (`sender_randomness`) is given in the convention of the
  published HPKE vectors: for X25519, the ephemeral key pair is
  `DeriveKeyPair(ikm_e)` (also given as `ephemeral_private_hex` and
  `ephemeral_public_b64`); for X-Wing, `ikm_e` is ML-KEM-768's encapsulation
  randomness `m` (32 bytes) followed by the ephemeral X25519 private key
  (32 bytes). An SDK seals with given randomness in its tests only, through
  an internal entry point; in `tools/sealed_batch_formats.py` those entry
  points are the private functions `_seal_create`, `_seal_answer`,
  `_seal_validation_detail` and `_hpke_sender`.
- Every sealed message carries the KEM's output and the key schedule that
  sealed it, for an SDK that composes RFC 9180's key schedule itself: the
  create's `key_schedule` (with `enc_b64` beside it), and an `hpke` object
  (`enc_b64`, `shared_secret_hex`, `key_hex`, `base_nonce_hex`,
  `exporter_secret_hex`) with each answer, each freshly sealed decoy answer
  (`extra_answers_hpke`) and each validation detail. `info` is what
  Appendix C makes it: the header for the create, the labelled structures
  for answers and details. An SDK carries its own key schedule, so a
  library's limit on the length of `info` does not apply.
- Plaintexts of requests and answers are illustrative JSON. Appendix C fixes
  that a request's plaintext is the item of today's create and an answer's
  is today's result object, not their content. A decoy answer (one that a
  client must refuse) never carries the plaintext of the answer it stands in
  for: `answer-1-moved-to-index-0` carries answer 1's plaintext at index 0,
  and each other decoy carries a plaintext of its own or does not open.
- The `state` of a stored answer is a format 3 artifact in its form
  (Appendix B) whose bytes are placeholders: it does not open, because the
  state's plaintext and its wrap are step 2's formats, not Appendix C's.
- Where a vector names a reason for a refusal (`refused`, `reason`), the
  word is this implementation's name for the rule that refused; another
  implementation refuses at the same point under its own name.

## The sets

| File | Set (step 4's table) | Holds |
| --- | --- | --- |
| `epochs.json` | | The two test epochs: seed, record, its canonical bytes, the derived key pairs and key ids, the result-signing key |
| `header-and-id.json` | Header and id | For six cases (managed and Pool, both suites, one with the sealing suite and the result suite different, and a Pool case whose runs' names sort in another order than their first items): the inputs, the `pool` block, the header bytes, header hash, `enc` and batch id; and header inputs that must be refused |
| `sealing.json` | Sealing | The recipient key pair, the sender randomness, the key schedule, each request's plaintext, additional data, nonce and ciphertext, the `seal` block and the whole create body; twelve bodies per case that are read but must not open (another owner, endpoint, model, count, result key, `pool` block, `enc`; a request left out with the count lowered, a request left out with the count kept by repeating another, requests moved, a request repeated, a byte changed), each with the index that fails first; and `bodies_that_are_refused`, creates refused before anything is opened (fields out of order, a field name in another case, an unknown or a duplicate field, a mix of kinds in `requests`, an escape in a request, white space in the `seal` block, no requests, a count that differs from the requests, and result keys that the suite cannot seal to) |
| `receipt-refusal-detail.json` | Receipt, refusal, detail | The receipt and ones that must not verify (another id, another header, another key, a refusal's signature); the `seal` object of the reply; the stored receipt at `accepted/<id>.json` as an instance without the epoch hands it on (also with its members in another order), and handed-on answers that must not be accepted; a 409 body and a handed-on answer with a member given twice; the body of `400 sealed_request_rejected` (`answer_400_json`, also with its members in another order); `answers_as_received`, the 409 body, the handed-on answer and the 400 body as a client may receive them (another member, which is ignored, among them; a handed-on answer whose `sealed` is false or missing; and each body at its size limit and one byte over, refused before it is parsed); a signed refusal for each reason, with the body of its `409` (also with its members in another order) and the job file's `refusal`, and refusals that must not verify or be accepted; a validation error's sealed detail with its plaintext, and details that must not be shown (the same detail under another batch, a changed byte, an `enc` of the other suite's length that the epoch signed, another batch's detail, plaintexts that break a rule); `detail_plaintexts`, plaintexts of a detail as a JSON parser reads them; and `replies_as_received`, the reply to a create and the body of a `400` of another code at their size limits, with the status they came with: a `202` of 65,536 bytes and one byte over (refused before it is parsed), a `200` with a `status` (the instance's own reply, under the same limit) and one without (a stored receipt handed on, whatever other members it has, held to its 4096 bytes), and the `400`'s body of 16,438 bytes and one byte over |
| `answers.json` | Answers | The result key pair, the stored answers (with their names, infos, key schedules, signature inputs and the answers as returned), the final summary, a whole read of the finished job (`read_response_json`; `read_response_out_of_order_json` with its members in another order; `reads_with_a_member_given_twice`; `reads_as_received`, the read as a client may receive it, another member and `sealed` false or missing among them), and `client_checks`: the valid set, the same set in another order (accepted too), and for each rule of "What the client checks" sets that break only that rule (a summary signed by another key, changed after signing, of another batch, with this batch's id, epoch and count and another header hash, of another epoch, with another count, with a `kept` that does not fit the job; a shortened set, a repeated answer, a set of the right size that repeats one answer in place of another, a set of the right size that holds an answer the epoch signed for index `count`; an answer of another batch, of another index, of another run, with a changed byte, with an `enc` of the other suite's length that the epoch signed; an answer that does not open). `check` is the rule's number; `run_names`, names of a Pool run that a reader reads and refuses, at the bound of int64's range; and `partial_read`, the `200` answer of a read with `partial=1` (no summary, no `final`) that holds an answer that verifies and one with a changed byte, which the client reports (its position, index, check and reason) rather than drops |
| `deletion-marker.json` | (step 3) | Markers by `owner` and by `age`, one with an owner of 64 zeros, and markers that do not count (under another name, a malformed id, another `by`, `at` 0) |
| `sealing-document.json` | Key document | Step 4's six checks of the sealing key with a test issuer (`jwks_json`: an RSA key from fixed seeds signs the tokens, which carry the production ids) and a test Sigstore (`trusted_root_json`: a Fulcio-like CA, a CT log and a Rekor-like log, each an ECDSA key from fixed seeds): the valid answer of `GET /sealing-key`, its document and binding, a custody list and its bundle (v0.3, a hashedrekord entry with inclusion proof, checkpoint and signed entry timestamp, a certificate for the custody list's signer identity with an embedded SCT); one case for each rule of the six checks that breaks only that rule, and the accepted cases at each boundary (the token's times, the list's times, the seal window's minute); `policy`, the production rules as the reference check compiles them |
| `job-file.json` | Job file | For each result suite: a job file in each state, one with `external` and one with `replaces`, each with the key pair from its seed and an answer that opens under it, and one whose seed does not give its public key; then a file in another spelling, one whose custom ids need escapes, a member given twice whose last value counts (accepted, and refused by the rule a wrong last value breaks), and files that break one rule each (not JSON, an unknown or missing member, `null` for an absent member, both `private_seed` and `external`, a newer `v` (refused as newer) and another, a batch id, model or result key that does not fit, an epoch the document does not name or whose signing key or times are not the document's, a header whose sealing key the epoch does not hold, a body or a refusal in an accepted file, a receipt or a refusal in a sealed file, a refused file without its refusal, a receipt or refusal that does not verify, custom ids of another count, a file that replaces itself or names a batch whose id is not its header's and enc's hash); for each file the bytes every writer makes of it |
| `tool.json` | Tool | `create --dry-run` for each suite, for an X-Wing create with an X25519 result key, and with job files whose names hold `&` and characters outside ASCII (printed as the job file spells text: `&` as it is, the others as `\u` escapes), with given randomness (its requests.jsonl, one of them spelled as a person may write it, with CR LF and no line ending after the last line; the plaintexts, each a line's exact bytes; what it prints, the job file and body file it writes), and `results` and `verify` on a read that holds, a summary changed after signing, an answer with a changed byte and a shortened set (what each prints on stdout, its exit code, and the answers.jsonl that `results` writes; a refusal prints `verified` false and the check's number only, and says why on stderr, which is not pinned) |
| `spelling.json` | (Appendix B) | For each JSON object of Appendix C's table, its valid bytes and the variants a reader refuses: white space, a trailing new line, an unknown, duplicate or missing field, fields out of order, upper-case hex, base64 without its padding or not canonical, an integer with a leading zero, above 2^53, negative or with a fraction or exponent (on the first integer that is not a constant), an escape, a byte that is not ASCII |
| `gateway/pool-job.json` | | Two Pool jobs from their create to what the client reads, one for each suite: what the client knows from its create, under the names that `answers.json` has, with the API key and the custom ids; the create's body (`create_body_json`) and the `202` to it (`create_response_json`); a read while the job runs (`running_response_json`) and the read of the finished job (`read_response_json`); `runs_in_store`, for each request the runs whose answers the gateway's store had at the end, which no client sees; and `expect`, what the client has to find: the summary's status, counts and times, the three sums of its usage (which also has `is_byok`, false here), each request's run and the text its answer opens to, and the status and counts of the running read. In `pool-x25519-expired` the order was filled for two of three requests, request 1 was run twice, and the summary names its second run; in `pool-xwing-refused` the account had too little credit for the order |
| `primitives/hpke-rfc9180.json` | | Published: RFC 9180's vector for DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-256-GCM, in the accumulated form of Go 1.26.12's `src/crypto/hpke/testdata/rfc9180.json`, with the accumulation written out |
| `primitives/hpke-pq.json` | | Published: draft-ietf-hpke-pq's vectors for ML-KEM-768 (KEM 0x0041) and for MLKEM768-X25519, that is X-Wing (KEM 0x647a), with HKDF-SHA256, as Go 1.26.12 carries them in `src/crypto/hpke/testdata/hpke-pq.json` |
| `primitives/mlkem768-accumulated.json` | | Published: C2SP CCTV's accumulated vectors for ML-KEM-768 (100 and 10,000 iterations), with the values Go 1.26.12 checks in `src/crypto/mlkem/mlkem_test.go` |

The files in `primitives/` are transcribed, not generated. The installed
`cryptography` has ML-KEM-768, but only with its own randomness, so
`tools/sealed_batch_formats.py` carries ML-KEM-768 (FIPS 203) in pure
Python for sealing with given randomness, for vectors and tests only (it is
not constant time). It passes these three files (the 10,000 iterations were
run once by hand; the tests run 100), and the tests also check it against
`cryptography`'s ML-KEM-768 and X-Wing where the installed version has
them. The module needs `cryptography` 42.0 or later and says so by name
when it finds an older one. Making `sealing-document.json` (so `generate`
and `check` too) also needs its deterministic ECDSA (RFC 6979), which 47.0
and 50.0 have; the module asks for it by name. Reading the vectors does
not need it.

## The test issuer and the test Sigstore

`sealing-document.json` stands a test issuer and a test Sigstore in for
Google's keys and the public Sigstore, so that every check can be run
offline and broken one rule at a time. Its bundles are real Sigstore
bundles: cosign 3.1.6 verified the valid one, offline, with
`cosign verify-blob --bundle bundle.json --trusted-root trusted_root.json
--certificate-identity <identity> --certificate-oidc-issuer <issuer>
custody-list.json`, and refused each bundle case: the identity, the
issuer, the leaf certificate, the SCT, the signature and the log entry each
for its own rule; the old cosign format as a usage error (cosign takes a
trusted root only with the new bundle format); and a public key in place
of a certificate as a certificate mismatch (the log entry holds a
certificate, the bundle a bare key). sigstore-python 4.5.1 verified the
valid one too, and refused each bundle case for its own rule; its
certificate path check needs the leaf's authority key identifier. The test
CA and leaves also carry subject key identifiers. A real verifier needs
exactly that trusted root: the CA's certificate, the CT log's key (the certificate
carries an SCT) and the log's key (the entry carries a signed entry
timestamp and an inclusion proof whose checkpoint the log signed). The
reference check (`tools/sealing_key_check.py`) agrees with every case it
covers, which the tests check: all but the bundle cases, which it leaves
to cosign, and check 6, which it does not make (it records whether each
epoch can seal, without the minute, as a monitor). `policy` holds its
compiled production rules, so that drift between the two fails a test.

## Decisions

Where Appendices A, B or C left room, the design's owner decided as follows;
the vectors follow these decisions, and the design documents state them:
`sealed-batches-step-3.md` (most of them in its Appendix C),
`sealed-batches-step-4.md` and Appendix B of `sealed-batches.md`.

1. **Limits that Appendix C's table left out.** The `seal` object in the
   API's answers and the signed refusal: 4 KiB each. An answer as returned:
   the stored answer's 256 MiB. A reader checks the size before it looks at
   a byte. The answers that carry such an object are read the same way: a
   handed-on receipt (`{"id":..,"sealed":true,"seal":{..}}`) and the body of
   `409 sealing_key_expired`, 4 KiB each; the body of
   `400 sealed_request_rejected`, 16,438 bytes (the detail's 16 KiB and the
   54 bytes around it).
2. **An empty `run`.** `run` is empty exactly when the batch id is
   `batch_<32 hex>` (managed); it is the one text that may be empty.
3. **A run's name.** `<generation>-<n>`: each part a decimal integer
   within int64's range (at most 9223372036854775807), since the gateway
   writes both as int64, in digits only, with no sign and no leading
   zeros, and `n` at least 1 (`9-1`, `1801101300000001-12`,
   `9223372036854775807-9223372036854775807`; not `1-0`, `01-1`, `+1-1`,
   `-1-1`, `1--1`, `9223372036854775808-1`, `9999999999999999999-1`).
   `run_names` has the largest value and one more in each part.
4. **`kept`.** Present exactly for a Pool batch id (`batch_pool_`). Its
   entries are in the record's order: by the first index each entry names,
   ascending; a reader refuses any other order. Each run is named once.
   `items` is a comma-separated list of `a` or `a-b` (a < b), in decimal
   without leading zeros, ascending, neither overlapping nor adjacent
   (`0-1,3`, not `0,1,3`). A client requires every index from 0 to `count`
   minus 1 to be named exactly once (check 1:
   `summary_with_kept_that_does_not_fit`).
5. **The plaintext of a validation error's detail.** JSON in UTF-8 as a
   JSON parser reads it. Its bytes must be valid UTF-8, which every client
   checks before it parses them (Go `utf8.Valid`, JavaScript a fatal
   `TextDecoder` with `ignoreBOM: true`, Python a strict decode); a byte
   order mark is refused. Member names are compared exactly, after JSON's
   escapes are read (`Index` is not `index`; `\u0069ndex` is). Of a member
   given twice, the last counts. Any other member is ignored. `index` is
   judged by its IEEE 754 binary64 value, the value every SDK's JSON parser
   gives: a JSON number whose binary64 value is a whole number from 0 to
   `count` minus 1 is accepted (`1.0`, `1e0`, `10e-1` and
   `1.0000000000000001` are 1; `1e-400` is 0); a number whose binary64 value
   is not whole (`1.5`, `0.9999999999999999`), is outside the range, or
   overflows to infinity (`1e400`) is refused; `true` and `"1"` are not
   numbers. `rule` is 1 to 64 of `a`-`z`, `0`-`9` and `_`. `message` is a
   string of at most 4096 bytes in UTF-8. An escape that names a lone
   surrogate in it (`a\ud800b`) is read as U+FFFD and counts as its 3 bytes,
   as Go's JSON parser reads it (JavaScript's `JSON.parse` keeps the lone
   surrogate, which writing the string as UTF-8, or `toWellFormed()`, makes
   U+FFFD); two escapes that make one character (a surrogate pair) are that
   character. A plaintext over 8 KiB is refused. `detail_plaintexts` has a
   case for each of these.
6. **"Cut to fit".** The enclave cuts `message` at a character boundary to
   at most 4096 bytes and to a plaintext of at most 8 KiB. Where the cut
   falls is not fixed, and no vector depends on it.
7. **The spelling of a create.** The `seal` block's own bytes are in its one
   spelling and at most 4 KiB wherever it sits in the body; each element of
   `requests` is a JSON string without escapes; the top-level fields are
   `endpoint`, `model`, `seal`, `pool` if there is one, `requests`, in that
   order, with exactly those names, no other field and no field twice;
   white space between the create's tokens is as today's. A text of the
   header (endpoint, model, Pool terms) is the decoded JSON string.
8. **The Pool terms in the header.** The create's texts as sent
   (`finish_within` `instant` stays `instant`, although the manifest keeps
   `60s`), with `on_deadline` `spot` and `min_privacy` `confidential` when the
   create leaves them out.
9. **X-Wing's `DeriveKeyPair`.** draft-ietf-hpke-pq's `DeriveKeyPair` as
   Go 1.26 implements it (`crypto/hpke`'s `MLKEM768X25519().DeriveKeyPair`):
   SHAKE256 `LabeledDerive` with the suite id `KEM` 0x647a and the label
   `DeriveKeyPair` to 32 bytes, then X-Wing's expansion of that private key.
   It is what step 1 uses (its vectors agree), and not the X-Wing draft's
   own `SHAKE256(ikm, 32)`. The draft's revision is the one whose vectors
   Go 1.26.12 carries in `testdata/hpke-pq.json`; Go's tree does not record
   its number.
10. **The owner.** Step 2's owner: the SHA-256, in lower-case hex, of the
    API key as the gateway's `lookupHash` takes it, that is the bearer value
    after `Bearer ` in `Authorization`, or the trimmed `x-api-key`. The
    vectors give that value as `api_key_preimage`.
11. **The `seal` object's receipt.** `receipt` is required in every `seal`
    object of the API's answers.
12. **The summary in the client's check 1.** The client compares the
    summary's `batch_id`, `header_hash`, `epoch` (the epoch id of its job
    file) and `count` with its own, then verifies its signature. No other
    relation between the summary's integers is a reader's rule beyond
    `ended_at` not later than `finalized_at`.
13. **The order of the answers.** The client checks the set of answers,
    one for every index, not the order in which they come
    (`answers_in_another_order` is accepted).
14. **The summary inside a read.** The read answers
    `{"id":..,"status":..,"sealed":true,"final":{..},"results":[..]}`, which
    may hold other members of a batch object. A client gets the summary's
    stored bytes, and each answer as returned, back by writing `final` and
    each element of `results` in their one spelling (members in their
    order), and checks those. `read_response_json` is such a read.
15. **The manifest of schema 2.** A reader keeps step 2's rules (the id's
    form follows `kind`, `pool` is present exactly for a Pool job,
    `deadline_bound`, the texts' and integers' forms) and adds the design's
    for schema 2 (`seal` present exactly when `sealed` is true, the result
    key's length for its suite). It does not check what a Pool term says
    (`instant` with `finish_within` `60s`), nor `end_bound`'s value.
16. **The signed refusal on the wire.** The body of `409 sealing_key_expired`
    is `{"error":{"code":"sealing_key_expired","refusal":{..}}}`, the
    refusal object in its one spelling, and the sealed job file's `refusal`
    is the base64 of that object's bytes.
17. **A result key that cannot be sealed to.** A create whose result key
    the suite cannot seal to is refused, as a rule about the clear part:
    a trial encapsulation must succeed. That refuses an X25519 key of small
    order (the all-zero key among them), an X-Wing key whose ML-KEM-768 part
    fails FIPS 203's modulus check, and an X-Wing key whose X25519 half is
    of small order. `bodies_that_are_refused` has a create for each.
18. **Answers of the API are ordinary JSON.** Every answer a client
    receives (the body of `409 sealing_key_expired`, a stored receipt handed
    on, a read of a finished job, and the others) is read as stock JSON
    parsers read it: members in any order, white space as today's, and of a
    member given twice the last. Only an object that a client hashes or
    verifies is written again, from the parsed members, in its one spelling:
    the `seal` object, the refusal, the summary and each answer. So a member
    given twice cannot change what verifies; stored bytes read in their one
    spelling still refuse one. `answer_409_out_of_order_json`,
    `handed_on_out_of_order_json` and `read_response_out_of_order_json` are
    such answers with the members of every object in reverse order and white
    space. `answers_with_a_member_given_twice` (the 409 body's `reason`, the
    handed-on answer's `receipt`) and `reads_with_a_member_given_twice` (the
    summary's `created_at`) give a member twice: last right, which is
    accepted, and last wrong, which the signature refuses. The bytes of an
    answer are valid UTF-8 with no byte order mark, checked before they are
    parsed (JavaScript reads the bytes with a fatal `TextDecoder` with
    `ignoreBOM: true`, not `response.json()`; Python decodes them strictly
    itself, not with `json.loads` on the bytes, which strips a byte order
    mark, nor with `requests`'s `.json()`, which strips one too without a JSON
    Content-Type and with `application/json` refuses one and reads an invalid
    byte as U+FFFD); a member other than those shown is ignored, except inside
    an object that is written again; member names are compared exactly, after
    JSON's escapes are read (a Go client does not rely on `encoding/json`'s
    matching of struct fields, which ignores case); and an integer of an
    object that is written again is read by its binary64 value and written
    back as an integer (`3.0` and `0e0` are 3 and 0), a value that is not
    whole or is outside its range being refused. The body of
    `400 sealed_request_rejected` is read the same way, its detail written
    again in its one spelling (`answer_400_json`,
    `answer_400_out_of_order_json`). `answers_as_received` and
    `reads_as_received` hold, for two cases, the answers as a client may
    receive them, each with what the client makes of it.
