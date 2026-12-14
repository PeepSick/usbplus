# TEST-ONLY TLS fixture

These files exist **only** for `scripts/check-federation-7.1.mjs` and the phase
7.1 evidence run. They are a self-signed Ed25519 certificate/key pair generated
by `scripts/generate-test-tls.mjs` with `node:crypto` only (no external binary,
no new dependency):

- `relay.test.crt.pem` — self-signed CA/leaf `CN=USB Mesh Federation TEST-ONLY relay`,
  SAN `DNS:localhost, IP:127.0.0.1, IP:::1`, valid 2026-01-01 .. 2120-01-01.
- `relay.test.key.pem` — its private key. It protects nothing.

The key is committed on purpose so the offline, hermetic 3-OS suite can start a
real TLS 1.3 relay without generating certificates at test time or shelling out
to `openssl`. **Never** use it outside tests: it is not a secret, it is not
trusted by anything, and it must not be copied into a deployment.

Regenerate with:

```
node scripts/generate-test-tls.mjs
```
