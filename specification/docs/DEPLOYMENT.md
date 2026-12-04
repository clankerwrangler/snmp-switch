# Deployment and operations

This guide covers Docker configuration, host storage, multi-switch topologies, native Python execution, and running the test images.

## Docker configuration

Run `./switchlab.sh` (`.\switchlab.ps1` on Windows PowerShell) to configure and manage the container without editing Compose files or installing Python on the host. `./switchlab.sh setup` writes `.env` (including `COMPOSE_FILE`) and any bridge port override so both `./switchlab.sh up` and `docker compose up -d` use the active profile. Run `./switchlab.sh update` (`.\switchlab.ps1 update` on Windows) to fast-forward a clean Git checkout (`git pull --ff-only`) and rebuild the container with the updated launcher when new commits are pulled (pass `--force` to rebuild even when already up to date).

To configure environment variables manually, copy [`.env.example`](../../.env.example) to `.env`:

- `SWITCHLAB_BIND_ADDRESS`: Host IPv4 address to bind (default `127.0.0.1`). Set a host LAN IPv4 address for LAN access; put a reverse proxy in front if you need HTTPS.
- `SWITCHLAB_HTTP_PORT`, `SWITCHLAB_SNMP_PORT`, `SWITCHLAB_COA_PORT`: Published host ports (defaults `8000`, `161`, and `3799`). In default single-switch mode, the container listens on `8000`, `161`, and `3799` internally.
- `SWITCHLAB_RESTART`: Docker restart policy (default `no`; set `unless-stopped` to start after reboot).

### Persistent host storage

Docker bind-mounts two host directories beside `compose.yaml` so configurations, SNMP settings, certificates, and templates survive `docker system prune` and volume wipes:

- `./data` (`SWITCHLAB_DATA_DIR`, mounted at `/data`): Lab database (`switch.db`) and saved switch configuration.
- `./secrets` (`SWITCHLAB_KEY_DIR`, mounted at `/key`): Fernet encryption key (`config.key`, mode `0600`) created on first start.

Both directories are listed in `.gitignore` and `.dockerignore`. Back up `./data` and `./secrets` together — saved settings can only be read with their matching `config.key`.

On Linux, `./switchlab.sh` automatically creates `./data` and `./secrets` (`0700`) before starting Docker and sets `SWITCHLAB_UID` / `SWITCHLAB_GID` to your host user's non-root UID:GID (or keeps the container at `10001:10001` and sets directory ownership to `10001:10001` when run as root). If you invoke `docker compose up -d` directly without `./switchlab.sh`, create both directories first and set `SWITCHLAB_UID`/`SWITCHLAB_GID` in `.env` as needed.

## Multi-switch topologies

Switch Lab runs 0 or more peer virtual switches and inter-switch links inside one container (fresh installations seed one switch, and any switch can be added or deleted). Each switch has its own ports, VLANs, FDB, SNMP listener, and RADIUS policy; endpoints, supplicant templates, certificates/CSRs, and the simulation clock live at the shared lab layer, and SNMP access, VLANs, or RADIUS settings can be copied between switches.

Run `./switchlab.sh setup` and choose one of the two multi-switch profiles:

### Host network mode (Linux)

Uses [`compose.host.yaml`](../../compose.host.yaml) so each virtual switch binds a distinct host IPv4 address on UDP `161`.

1. Assign static secondary IPv4 addresses on the host NIC. On Debian with `ifupdown`, add `/etc/network/interfaces.d/switchlab-ips` (replace `ens192` and the example addresses with your interface and subnet):

   ```text
   iface ens192 inet static
       address 192.0.2.11/24
   iface ens192 inet static
       address 192.0.2.12/24
   iface ens192 inet static
       address 192.0.2.13/24
   ```

   Apply with `sudo ifup ens192` (or add temporary addresses with `sudo ip addr add 192.0.2.11/24 dev ens192`).

2. Allow unprivileged users on the host to bind UDP `161` (container `sysctls` do not apply under `network_mode: host`), or assign SNMP ports `1024` or higher per switch:

   ```sh
   echo 'net.ipv4.ip_unprivileged_port_start=161' | sudo tee /etc/sysctl.d/99-switchlab.conf
   sudo sysctl --system
   ```

3. Run `./switchlab.sh setup`, select **Multi-switch host network (Linux)**, and start the container.
4. Open **Topology** in the web UI, add switches with distinct host IPs on UDP `161`, and link ports with **Connect switches**.

### Bridge mode (Linux, macOS, Windows)

When `network_mode: host` is unavailable, run `./switchlab.sh setup` and select **Multi-switch bridge**. The script generates a gitignored `compose.multi.override.yaml` file that unpins container SNMP/CoA ports, maps either distinct host IPs on UDP `161` or multiple host UDP ports, and prints the **Listen IP** (`0.0.0.0`), **Listen Port**, **CoA Port**, and **Management IP** values to enter under **Topology**. Leaving **SNMP listen IP** blank in Docker bridge mode defaults to `0.0.0.0`.

Run `./switchlab.sh reset` to return to the default single-switch profile.

## Native Python execution

Python 3.12 or newer is required; the compiled UI is included in the repository.

```sh
python -m venv .venv
# Linux/macOS: . .venv/bin/activate
# Windows: .venv\Scripts\activate
python -m pip install .
python -m uvicorn switchlab.api:app --host 127.0.0.1 --port 8000 --workers 1
```

In native mode, SNMP and CoA bind the ports configured in the UI, and data and key files default to `data/switch.db` and `secrets/config.key`. EAP-TLS, PEAP, EAP-TTLS, and EAP-TEAP require the managed Linux helper shipped in Docker; Python-only native installs support MAB (see [RADIUS setup](RADIUS.md)).

## Testing

The test targets in [`Dockerfile`](../../Dockerfile) package all Python, Net-SNMP, EAP, and Chromium dependencies:

```sh
docker build --target test -t switchlab-test .
docker run --rm --cap-drop ALL --security-opt no-new-privileges --sysctl net.ipv4.ip_unprivileged_port_start=161 switchlab-test
docker build --target browser-test -t switchlab-browser-test .
docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges switchlab-browser-test
```

[`.github/workflows/ci.yml`](../../.github/workflows/ci.yml) runs backend tests, EAP manifest checksum verification, and UI static-bundle parity checks on pushes to `main` and pull requests.
