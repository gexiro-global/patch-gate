# Threat model

`patch-gate` processes untrusted unified and Git diff inputs targeting an operator-selected repository root. Primary attack vectors include path traversal (`..`), absolute paths, Windows drive prefixes and colon alternate data streams, existing or diff-created symlinks and junctions, NUL bytes or malformed non-UTF-8 pathnames, resource exhaustion from oversized patches or path headers, and Git apply semantic mismatches between parser validation and filesystem state.

The core has no third-party runtime dependencies, enforces explicit byte caps (64 MiB patch input, 4096 decoded bytes per pathname), rejects existing symlinks and symlink-mode diffs before and immediately prior to execution, fails closed on ambiguous syntax, and hands atomic validation and application off to `git apply`.

Out of scope: an attacker with concurrent write access to `--root` or parent directories can attempt a TOCTOU race between Python preflight checks and the separate `git apply` child process, and untrusted `PATH` / Git configuration is not sandboxed by `patch-gate`. Run untrusted diffs inside an isolated workspace or container sandbox when concurrent local adversaries are in scope.
