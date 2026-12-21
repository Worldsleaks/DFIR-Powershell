# Forensic Governance — ArtifactHog 3.35

Use these offline workflows on authorized, stable copies. They complement the
existing acquisition verifier, detached Ed25519 manifest signature and age
archive encryption. Governance adds **signed custody attestations**, two-party
custody handoff, restricted AI disclosure candidates and verifiable return
citations. It does not authenticate physical custody, establish legal
admissibility, certify GDPR compliance, detect all sensitive data or authorize
an external transfer. A trusted operator still has to verify evidence and
approve its use. No network or AI provider is contacted.

## Prepare a minimized AI disclosure candidate

Start from an independently verified, default-pseudonymized 3.31+ AI-ready
folder or enterprise bundle. Record the SHA-256 of its SHA256SUMS separately.
Do not start from a raw acquisition, an identifier-enabled export or a bridge.

```sh
artifacthog-desktop governance share --input incident-ai --sha256 "$SOURCE_SHA" \
    --policy minimal --output share-001 --private-output PRIVATE-map-001
```

The Python source equivalent is `python -m artifacthog_analysis.governance`
from the analyst directory. The desktop Reports tab has **Minimized AI share**.
Both output locations must be fresh, outside the source and non-nested. Store
the private map in an access-controlled location, separate from the share.
Never transfer the private map to an AI service.

| Profile | Fields retained | Time handling |
| --- | --- | --- |
| minimal (default) | Fixed typed event/action labels, selected event/status numbers, new host/acquisition/peer tokens | UTC hour buckets; separate event and observation clocks |
| technical | Minimal plus selected numeric process/network/file context and re-keyed process, account, path and other pseudonyms | Exact normalized source/observation time |

Both profiles project every verified row into category-specific independently
usable JSONL files. They discard unstructured text, unknown fields, raw paths,
original host/peer tokens, source artifact/hash references and original case
labels from the share. All identifiers are re-keyed with a fresh in-memory
random secret, stored only in the sealed PRIVATE mapping to reproduce the projection and citation binding. Never disclose this key or map. Equality is scoped to the one packet. Even
minimal output can reveal sensitive patterns, counts and timing: neither profile
is anonymous or a substitute for organizational disclosure policy.

The share contains a fixed classification (`restricted_review_only`),
per-category sensitivity labels and counts, resolution/coverage limitations (every JSONL row also identifies its policy and time resolution),
English and Spanish prompts, citation template and SHA256SUMS. The private
directory contains original acquisition/chunk/artifact references with precise
record locators and exact clocks, the independently hashed share inventory,
and its own SHA256SUMS. Record the three inventory digests independently.
A write failure leaves an INCOMPLETE marker on the share until its private
map has been sealed. Never share incomplete output.

## 2. Establish independent custody trust

Generate each operator's Ed25519 key using the organization's trusted key
management process. For an offline test with OpenSSL:

```sh
openssl genpkey -algorithm ED25519 -aes-256-cbc -out custodian.pem
openssl pkey -in custodian.pem -pubout -out custodian.pub.pem
python -c 'from cryptography.hazmat.primitives import serialization as s; print(s.load_pem_public_key(open("custodian.pub.pem","rb").read()).public_bytes(s.Encoding.Raw,s.PublicFormat.Raw).hex())'
```

Keep private keys outside evidence and disclosure folders; protect them with
encryption and OS ACLs. Never commit them. The administrator creates an
independent trust roster; replace each placeholder with the generated 64
lowercase hex characters for that operator's distinct public key:

```json
{
  "schema": "artifacthog.governance.trust/1",
  "case_id": "IR-42",
  "operators": [
    {"actor": "custodian-a", "roles": ["custodian"], "public_key_hex": "REPLACE_WITH_PUBLIC_KEY_HEX"},
    {"actor": "custodian-b", "roles": ["custodian"], "public_key_hex": "REPLACE_WITH_PUBLIC_KEY_HEX"},
    {"actor": "reviewer", "roles": ["reviewer"], "public_key_hex": "REPLACE_WITH_PUBLIC_KEY_HEX"},
    {"actor": "analyst", "roles": ["analyst"], "public_key_hex": "REPLACE_WITH_PUBLIC_KEY_HEX"}
  ]
}
```

Record the trust roster SHA-256 via an independent channel. The ledger binds
this roster, case ID and authorized key to every signature. Do not derive trust
from a key embedded in a ledger. Rotation/revocation is not automatic: a new
roster requires a new separately governed ledger; preserve previous anchors.
The roster is local, not part of an AI packet.

## 3. Record signed custody events

Record a subject as a SHA-256 digest of a verified acquisition, derivative
inventory, AI share inventory or review result: kinds `acquisition`,
`derivative`, `ai_share`, `review`. Use the same digest and kind throughout
its history. Commands attest to an operator's actions; `verify` does **not**
run the original evidence verifier on the subject. Run that verifier separately
before signing. On Windows, normalize Get-FileHash output to lowercase.

```sh
artifacthog-desktop governance append --trust trust.json --trust-sha256 "$TRUST_SHA" \
  --key custodian.pem --encrypted-key --actor custodian-a \
  --action register --kind ai_share --subject "$SHARE_SHA" --output ledger-001.json
```

Record the returned ledger SHA-256 independently. To append, pass
`--previous ledger-001.json --previous-sha256 "$LEDGER_001_SHA"` with a fresh
output file and the next action. All entries are signed and hash-linked. No
in-place rewriting, shared passwords or automatic transmission.

| Action | Authorized role / transition |
| --- | --- |
| register | Custodian registers a previously unregistered subject |
| verify | Current custodian attests separate verification; required before a handoff or share decision |
| offer_transfer | Verified current custodian proposes a transfer to another roster custodian using --recipient |
| accept_transfer | Named receiving custodian signs exact offer's entry_sha256 via --related; becomes custodian and must attest verification again |
| cancel_transfer | Current custodian cancels a pending offer by its exact entry_sha256 |
| review / ai_review | Analyst or reviewer records related finding/response digest using --related and disposition using --decision (observed, needs_review, accepted, rejected) |
| approve_share / reject_share | Independent reviewer (different from current custodian) records decision on a verified ai_share subject; no upload or permission grant by the software |

A pending handoff blocks a new share disposition. Acceptance clears prior share
decision and verification state. The signed decision is an audit attestation,
not proof that an external recipient or policy permits disclosure.

```sh
artifacthog-desktop governance verify --ledger ledger-003.json --sha256 "$LATEST_LEDGER_SHA" \
  --trust trust.json --trust-sha256 "$TRUST_SHA"
```

The result reconstructs subjects, current custodians, pending offers, latest
reviewer decisions, entry count and chain head. The graphical Reports tab
offers **Verify custody**. Preserve the latest digest independently (e.g. in a
controlled incident ticket). Without that anchor, a signer can create an
alternative fork or present a valid older prefix. Local timestamps are
operator-clock attestations, not trusted timestamp authority signatures.

## 4. Resolve AI citations locally

After organizational authorization, only the share candidate may be provided
to the approved review environment. Copy exact GOV IDs cited by the model to
a local request JSON using the supplied template. No free-text claims are
needed for citation resolution.

```json
{"schema":"artifacthog.governance.citations/1","citations":["GOV:REPLACE_WITH_64_HEX_REFERENCE_ID"]}
```

```sh
artifacthog-desktop governance resolve --share share-001 --share-sha256 "$SHARE_SHA" \
  --private PRIVATE-map-001 --private-sha256 "$PRIVATE_SHA" \
  --source incident-ai --source-sha256 "$SOURCE_SHA" \
  --request request.json --output PRIVATE-review-001
```

The resolver verifies all three independent inventories, checks packet
identity, exact row hash and locator and re-reads the selected original
derivative chunk against its catalog. It then reproduces the HMAC identifier and entire projected row using the private packet binding key, rejecting cross-wired valid source references. Result includes private original artifact
and acquisition digests/locators; keep it local. It does not validate the AI's
conclusion or reverify raw acquisition authenticity. Record the response or
review result SHA-256 in the ledger using `ai_review`.

Limits: 100 roster operators, 10,000 signed ledger entries/16 MiB, 500,000 input
rows, 256 MiB each for projected share records and private map, and 1,000
selected citations. Caps fail closed. Native synthetic tests exercise
authorization roles, wrong-key rejection, transfer/cancellation, modified
inventories, data minimization, exact citation binding and frozen executable
commands. Production identity/key governance, legal requirements and enterprise
deployment validation remain separate.
