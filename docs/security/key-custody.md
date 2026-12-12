# Key Custody

Phase 1 adds a pluggable key-custody path for subject data-encryption keys
(DEKs). The production pattern is:

```text
deployment root secret -> HKDF tenant/subject KEK -> AES key-wrap -> stored DEK envelope
```

The implementation lives in `heartwood/key_custody.py`.

## Signing-Key Custody And Provenance Trust

The same custody root also derives per-principal Ed25519 signing keys for
provenance. This keeps importer identities stable across process restarts, but
it expands the root secret's blast radius: compromise of
`HEARTWOOD_KEY_CUSTODY_ROOT_B64` enables both subject data decryption and
provenance forging for any principal in that tenant.

Treat the custody root as both a data-encryption root and an identity root.
Store it only in managed secret storage such as KMS, HSM, or a vault, restrict
operator access, and rotate it with a migration plan that preserves legacy
public-key aliases for audit verification.

For a multi-agent setup, use
[`multi-agent-identity.md`](multi-agent-identity.md). It documents
`heartwood init-identity`, the `HEARTWOOD_KEY_CUSTODY_ROOT_B64` env-root path,
and the rule that the root stays in the customer's vault while Heartwood stores
only public principal keys.

## Modes

| Mode | Class | Use |
|---|---|---|
| `raw-local` | `RawKeyCustodian` | Backward-compatible local mode for existing stores and small tests |
| `hkdf-aeskw-local` | `LocalKmsCustodian` | Phase 1 KMS-compatible pattern using a vault-provided root secret |
| implementation-defined | `KeyCustodian` + `SigningKeyCustodian` protocols | External wrapping and durable Ed25519 signing through an injected provider adapter |

Production should pass a custodian whose root secret comes from KMS/HSM/vault
storage. The local class exists to verify the envelope pattern without adding a
managed dependency.

The public extension seam is capability-based. An external implementation
supplies `wrap(...)`, `unwrap(...)`, `info(...)`, a stable `key_id`, and
`ed25519_signer(...)`. Strict mode, audit anchors, manifest sealing, and
provenance dispatch through that protocol rather than requiring the local
implementation class. Provider clients, credentials, key provisioning, and
managed-service configuration are intentionally outside the public core.

## Environment Configuration

Set a 32-byte base64url root:

```powershell
$root = [Convert]::ToBase64String((1..32 | ForEach-Object { Get-Random -Minimum 0 -Maximum 256 }))
$env:HEARTWOOD_KEY_CUSTODY_ROOT_B64 = $root
$env:HEARTWOOD_KEY_CUSTODY_KEY_ID = "local-root-v1"
```

Then start Heartwood normally:

```powershell
heartwood bulk-remember --input .\records.jsonl --db .\heartwood.db
```

When the env var is present, newly created subject DEKs are stored as wrapped
envelopes. A process with the root also wraps existing raw keys when it first
resolves them, including during recall. After that, every process that opens the
shared store needs the same custody root and key ID, including read-only
servers. Configure the shared root and key ID before the first write.

### Storing the Custody Root in macOS Keychain (Without argv)

On macOS, never pass the custody root in command-line arguments (for example,
**never** run `security add-generic-password -w "$(...)"`): process arguments
are briefly visible via `ps` and can be captured in shell history. Instead,
write the root via `security -i` on stdin or through a small Python `keyring`
helper (without `-U`, so an existing custody root is never overwritten by
accident):

```sh
# Option 1: pipe into security -i over stdin (no extra packages)
python3 - <<'PY'
import base64, secrets, subprocess
root = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii").rstrip("=")
subprocess.run(
    ["security", "-i"],
    input=f'add-generic-password -a local-root-v1 -s heartwood-custody-root -w "{root}"\n',
    text=True,
    check=True,
)
PY
```

To store an existing root interactively without placing it in `argv`, pass `-w`
as the last flag so `security` prompts on the TTY:

```sh
security add-generic-password -a local-root-v1 -s heartwood-custody-root -w
```

Or use Python's `keyring` package (`pip install keyring`), reading from memory
or stdin (`getpass.getpass()` / `sys.stdin.read().strip()`):

```sh
# Option 2: Python keyring helper (secret never enters argv)
python3 - <<'PY'
import base64, secrets, keyring
if keyring.get_password("heartwood-custody-root", "local-root-v1") is not None:
    raise SystemExit("Refusing to overwrite existing Keychain entry")
root = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii").rstrip("=")
keyring.set_password("heartwood-custody-root", "local-root-v1", root)
PY
```

Export the stored root in a new terminal before launching Heartwood or MCP
clients (only the service and account names appear in `argv`):

```sh
export HEARTWOOD_KEY_CUSTODY_ROOT_B64="$(security find-generic-password -a local-root-v1 -s heartwood-custody-root -w)"
export HEARTWOOD_KEY_CUSTODY_KEY_ID="local-root-v1"
```

### MCP Server Startup Validation

When `heartwood.adapters.mcp_server` starts (and again at lazy initialization
and before writes), it validates the custody configuration fail-closed without
echoing `HEARTWOOD_KEY_CUSTODY_ROOT_B64`:

- **Missing root:** if `HEARTWOOD_KEY_CUSTODY_KEY_ID` is set (or
  `HEARTWOOD_KEY_CUSTODY_ROOT_B64` is explicitly set to an empty value), or if
  the target tenant already holds active wrapped keys, the server refuses to
  start rather than falling back to `raw-local`.
- **Unexpanded variable reference:** if `HEARTWOOD_KEY_CUSTODY_ROOT_B64` looks
  like an unexpanded `${...}` / `{env:...}` placeholder, the server refuses to
  start and instructs launching the tool from a new terminal after the variable
  is exported.
- **Invalid base64 or wrong length:** values that are not valid base64/base64url
  (including values wrapped in surrounding quotes or ending in a CR/LF line break
  or whitespace—the error explicitly instructs removing quotes / trailing line
  breaks without echoing the value) or that decode to fewer than 32 bytes are
  refused with a specific message.
- **Wrong key ID or wrong custody root:** when active wrapped keys already exist
  for the tenant, the server verifies the key ID matches and test-unwraps one
  existing active key with the configured root. A different key ID or a
  different root under the same key ID refuses to start and writes nothing.

To derive the non-secret `HEARTWOOD_ANCHOR_ROOT_FINGERPRINT` required for
signed recall/erasure receipts and `heartwood verify-audit` without exposing the
custody root or signing private key, run:

```bash
heartwood anchor-fingerprint \
  --db /absolute/path/to/heartwood.db \
  --anchors /absolute/path/to/audit-anchors.jsonl \
  --key-id local-root-v1
```

## Python API

```python
from heartwood import Heartwood, LocalKmsCustodian

custodian = LocalKmsCustodian(root_key=b"\x01" * 32, key_id="vault-root-v1")
db = Heartwood(path="heartwood.db", tenant="tenant:ops", key_custodian=custodian)
```

Check custody state for a subject:

```python
db.key_custody_info("customer:42")
```

## Tenant Key Lifecycle

Provision a new tenant root locally, then deliver `material.env()` through the
approved provisioner/secret store path:

```python
from heartwood import provision_tenant_root

material = provision_tenant_root("tenant:acme", key_id="tenant:acme-root-v1")
custodian = material.custodian()
```

Migrate a legacy raw-local store into wrapped custody:

```python
from heartwood import LocalKmsCustodian, RawKeyCustodian, rewrap_tenant_keys
from heartwood.store import Store

store = Store("heartwood.db")
new_root = LocalKmsCustodian(root_key=b"\x02" * 32, key_id="tenant:acme-root-v1")
report = rewrap_tenant_keys(
    store,
    tenant="tenant:acme",
    old_custodian=RawKeyCustodian(),
    new_custodian=new_root,
)
assert report.complete
```

When rewrapping an already-wrapped store under a different root, pass its
existing `LocalKmsCustodian` to `rewrap_tenant_keys(...)` as `old_custodian`.
A `RawKeyCustodian` asked to unwrap a wrapped key raises `RuntimeError` with
a message beginning "Wrapped subject key requires custody".
Bulk rewrap commits each subject separately, so any subjects completed before
a refusal stay migrated and rerunning with the correct old custodian resumes
the migration.

For root rotation, use `rotate_tenant_root(...)` so DEKs are re-wrapped and
legacy provenance public-key aliases are registered in the same operation.
Rotation of an existing production root requires your organization's approval.

To verify local crypto-erase after root destruction, use
`prove_crypto_erase_path(db_path, tenant=..., root_present=False)`. The proof is
valid only when no raw active DEKs remain; destroying the SQLite data files gives
the stronger full-tenant deprovision proof.

## Verification

```powershell
python tests/test_key_custody.py
```

The test proves that:

- the persisted key blob is an HKDF/AES-KW envelope;
- LocalKmsCustodian signing output remains byte-compatible through the public protocol;
- a non-local protocol implementation can drive provenance, strict manifests, and anchors;
- content survives restart when the same root secret is supplied;
- a different root secret fails closed;
- recall still verifies provenance over encrypted content.
- raw-local stores can be re-wrapped into custody idempotently;
- root rotation preserves historical provenance verification through aliases;
- crypto-erase proof rejects raw DEKs and accepts wrapped data with the root gone.
