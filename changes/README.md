# changes/

One immutable file per approved-for-pipeline request: `changes/<request-uuid>/<revision>.json`.

* Written **only** by the backend's Git service (service identity) in canonical form (sorted keys, 2-space indent, trailing newline).
* The pipeline reads the **committed bytes** at the exact commit, re-validates schema + policy independently, and checks the SHA-256 against the hash the backend recorded.
* Never edit these files by hand and never put secrets or raw firewall configuration here. A tampered file fails validation (`NOT_CANONICAL` / `hash_mismatch`) and is refused and audited.
