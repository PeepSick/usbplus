# Phase 7.4 independent-host qualification evidence

- run id: 20261218d
- tested commit: be81aff33cade323d839e6f81d6471a35d5a5a39
- generated: 2026-12-18T16:10:45.955Z
- hosts: win (windows), mac (darwin), linux (linux)
- relay: wss://62.83.78.83:443
- classification: independent_hosts
- runtime observed: yes; fixture: no
- The three hosts are the Windows PC, the Mac Mini and the Linux VPS. Same-host loopback/CI runs are not used as qualification.
- Node/authority protocol handlers run in long-lived qualification worker processes on each host; the relay is a real WSS process on the Linux host.
- No private keys, pairing codes, operator tokens or E2E plaintext are included.

Validator result: PASS
