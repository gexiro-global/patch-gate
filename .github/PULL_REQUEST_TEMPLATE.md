## Summary

Describe the change and why it is needed.

## Verification

- [ ] `python -m compileall -q src/patch_gate`
- [ ] `python -m ruff check src tests fuzz`
- [ ] `python -m pytest -q`

## Security Boundary

- [ ] Symlink traversal, path escape, and malformed hunk checks remain intact.
- [ ] No secret or private identifier appears in the diff.
