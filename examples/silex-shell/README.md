# Silex shell

This example accepts one HTTP/1.1 GET per loopback connection. It hashes
a workspace file and returns a signed execution receipt. It has no command
interpreter.

```text
GET /input.txt + X-Silex-Auth
          |
  proxy (Listen, Thread)
    |     |                  |
    |     +--> approval -----+--> worker (Sandbox, Stdio, read workspace, Thread)
    |          Proc[Exec]    |      one frame in, one frame out
    v                        v
  signer <------------- ExecutionRecord
  read keys, Declassify
    |
  CBOR body + 64 signature bytes
```

The proxy parses at most 4096 bytes with std.http. It accepts one
X-Silex-Auth field with a 32-byte token. The signer compares it with the
auth file in enclave storage. Only the match bit leaves the enclave.
A missing or incorrect token gives 401. Invalid requests, policy denials
and execution or signing failures give 403.

The canonical request is the relative path after the first slash. Its
SHA-256 and the connection nonce bind the authentication proof and approval
ticket. Each path has 1 through 240 ASCII bytes. Components permit letters, digits, hyphens,
underscores and single internal dots. Percent escapes are forbidden.
Approval and the worker each check this rule. The proxy assigns a connection
counter as the nonce. It restarts at one on each launch. It does not provide
replay protection across launches.

Approval consumes the ticket and sends one big-endian length-prefixed CBOR
text string. It closes the input pipe before reading. The worker requires
FIFO input and output at startup. It reads at most 4096 bytes of file data
plus one overflow probe, copies the data through a byte arena and joins a
hashing thread. The response payload is a CBOR byte string with the file
SHA-256. Approval checks framing and EOF, hashes that payload without the
length prefix, and waits for the child. It allows eight reads of up to
500 ms each and a 1000 ms wait. A protocol failure triggers an immediate
timed wait to kill and reap a running child.

## Build and verify

From the repository root, run both commands with OpenSSL 3 or later.

```sh
SILEX_CACHE_DIR="" cargo test --locked --offline --test m66
SILEX_CACHE_DIR="" cargo test --locked --offline --release --test m66
```

The test stages the templates under target in a private directory. It
replaces /WORKSPACE, /SECRETS, /WORKER and port 18080. The keys directory
is outside the workspace. Its seed and auth files each hold exactly 32 raw
bytes. The test uses a public RFC 8032 seed. Never deploy the test keys.

Build and verify the worker first. Put the verified executable and policy
SHA-256 values in BINARY and POLICY in approval. If either value is all zero,
approval refuses to start the worker. Copy ed25519 into the
staged proxy/vendor directory, then lock and build the proxy. Verify both
executables with the expected digest and manifest. Protect the binaries,
keys and parent directories from replacement for the deployment lifetime.
The receipt reports deployment pins. It cannot detect a trusted host owner
replacing the worker after verification. Only `@enclave` stack slots have
compiler-guaranteed `VolatileZeroize`. The signer reads files from
`<secrets-dir>` through a temporary host buffer because `fs_read` requires
host memory. The signer overwrites this buffer on a best-effort basis.
Enclave annotations do not provide hardware isolation.

For a 200 response, remove the last 64 bytes as the signature. The remaining
bytes are a deterministic CBOR array in this order.

```text
[1, nonce, req_sha256, approved_path, worker_policy_sha256,
 worker_sha256, exit_kind, exit_code, result_sha256]
```

The signer consumes both proofs and checks that the request hashes and
nonces match. It signs the ASCII domain `silex-shell-receipt-v1`, a zero byte and the exact array encoding.
Only the signature is released from enclave storage. Verify it with the
trusted Ed25519 public key and check every field against the request,
deployment, expected exit and expected result. The integration test uses
OpenSSL for this independent check.
