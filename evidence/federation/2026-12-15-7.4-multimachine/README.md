# Phase 7.4 independent-host qualification evidence

- run id: 20261215f
- tested commit: 8a9c86c59f8414acedd58b99258d62a2c354c1ec
- generated: 2026-12-15T06:13:48.564Z
- hosts: win (windows), mac (darwin), linux (linux)
- relay: wss://62.83.78.83:443
- classification: independent_hosts
- runtime observed: yes; fixture: no
- The three hosts are the Windows PC, the Mac Mini and the Linux VPS. Same-host loopback/CI runs are not used as qualification.
- Node/authority protocol handlers run in long-lived qualification worker processes on each host; the relay is a real WSS process on the Linux host.
- No private keys, pairing codes, operator tokens or E2E plaintext are included.

Validator result: PASS
