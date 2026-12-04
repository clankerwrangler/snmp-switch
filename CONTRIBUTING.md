# Contributing to Switch Lab

This guide covers local development, testing, UI bundling, database compatibility rules, and pull request requirements.

## Development setup

You need Python 3.12 or newer for the backend, and Node.js 22 with `pnpm` 11.19.0 for the web UI.

1. Create a Python virtual environment and install the package with test dependencies:

   ```sh
   python -m venv .venv
   # Linux and macOS:
   . .venv/bin/activate
   # Windows PowerShell:
   .\.venv\Scripts\Activate.ps1
   python -m pip install -e ".[test]"
   ```

2. Install the UI dependencies when editing files under `ui/`:

   ```sh
   cd ui
   pnpm install --frozen-lockfile --ignore-scripts
   ```

3. Start the development server from the repository root:

   ```sh
   python -m uvicorn switchlab.api:app --host 127.0.0.1 --port 8000 --workers 1
   ```

## Rebuilding the UI

Switch Lab commits the compiled web UI under `switchlab/static/` so Python-only installs can serve the application without Node.js. Whenever you edit files under `ui/`, rebuild the bundle before committing:

```sh
cd ui
node node_modules/typescript/bin/tsc --noEmit
node node_modules/vite/bin/vite.js build --configLoader native
```

Verify that no untracked or stale asset files remain:

```sh
git status --short -- switchlab/static
```

The CI workflow rebuilds the UI with `pnpm` 11.19.0 and fails when `switchlab/static/` differs from the fresh build output.

## Running tests

Run the Python test suite from the repository root:

```sh
python -m pytest -q --tb=short
```

Tests that depend on Net-SNMP CLI tools skip automatically when `snmpget` or `snmpwalk` are not installed on the host. To run the full Net-SNMP, native `eapol_test`, and Chromium UI smoke suites, build and run the Docker targets defined in `Dockerfile`:

```sh
docker build --target test -t switchlab-test .
docker run --rm --cap-drop ALL --security-opt no-new-privileges --sysctl net.ipv4.ip_unprivileged_port_start=161 switchlab-test
docker build --target browser-test -t switchlab-browser-test .
docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges switchlab-browser-test
```

If you have Playwright and Chromium installed locally, you can also run UI smoke checks directly with `python scripts/browser_check.py --mode ui`.

## Persisted database compatibility

Existing user databases must continue to load and reboot cleanly after upgrades without manual migration. `switchlab/storage.py` enforces strict key-set validation when composing stored configurations.

Whenever you add a field to any persisted Pydantic model in `switchlab/models.py`:

1. Give the field a safe backward-compatible default on the model.
2. Add the corresponding `.setdefault(...)` entry in `switchlab/storage.py:compose_configuration()` so older SQLite snapshots populate the field before strict shape validation runs.
3. Verify that `tests/test_radius_configuration.py::test_stored_db_backward_compatibility_across_all_models` passes without modifying the frozen historical snapshot to mask a missing default.

## EAP runtime helper manifest

If you modify `runtime/eap/eapol_test.config` or any `.patch` file under `runtime/eap/`, update the corresponding SHA-256 digest in `runtime/eap/source.json`. CI verifies these checksums on every push and pull request.

## Examples and privacy

Use only neutral, synthetic data in code, tests, documentation, commit messages, and screenshots:

- Documentation IPv4 ranges from RFC 5737, such as `192.0.2.0/24`, `198.51.100.0/24`, or `203.0.113.0/24`.
- Reserved documentation domains from RFC 2606 or `.example`, such as `corp.example` or `radius.example.com`.
- Locally administered MAC addresses, such as `02:00:00:00:00:11`.
- Clearly synthetic usernames, passwords, and test certificates.

Do not commit internal hostnames, private network addresses, real certificates, or credentials.

## Pull requests and license

Keep pull requests focused on one change and verify that all checks in `.github/workflows/ci.yml` pass locally before opening the pull request.

By submitting a contribution to this repository, you agree to license your contribution under the [MIT License](LICENSE).
