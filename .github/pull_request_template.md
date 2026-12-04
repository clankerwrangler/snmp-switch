## Summary

Describe the change and why it is needed.

## Verification

List the checks you ran locally, such as `pytest`, UI build, or Docker browser checks.

## Checklist

- [ ] `python -m pytest -q --tb=short` passes locally.
- [ ] If files under `ui/` changed, `switchlab/static/` is rebuilt and committed with no stale asset files.
- [ ] If persisted model fields were added, defaults are wired in `switchlab/storage.py:compose_configuration()` and the frozen database compatibility test passes.
- [ ] If files under `runtime/eap/` changed, SHA-256 checksums in `runtime/eap/source.json` are updated.
- [ ] Tests, docs, and examples use only synthetic data (RFC 5737 IPs, `.example` domains, locally administered MACs) with no private environment details or secrets.
