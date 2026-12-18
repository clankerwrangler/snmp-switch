# Switch Lab

An SNMP switch simulator with a web UI for single-switch and multi-switch topologies, VLANs, MAC learning, and RADIUS/802.1X port access (MAB, EAP-TLS, PEAP-MSCHAPv2, EAP-TTLS, and EAP-TEAP). It simulates switch management state without forwarding Ethernet frames.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/overview-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/screenshots/overview-light.png">
  <img alt="Switch overview with eight ports and selected-port link, VLAN, and endpoint details" src="docs/screenshots/overview-dark.png">
</picture>

## Demo

A 54-second walkthrough showing a three-switch topology, live RADIUS VLAN assignment, RFC 5176 CoA quarantine, per-switch SNMPv2c queries, and Windows AD CS client certificate enrollment ([MP4](docs/media/switchlab-showcase.mp4)).

https://github.com/user-attachments/assets/f48523be-3643-4504-b9d8-067b8229ebb1

## Quick start

**Requirements:** [Docker](https://docs.docker.com/get-docker/) (with Docker Compose) and [Git](https://git-scm.com/).

Clone the repository and launch the interactive menu (`.\switchlab.ps1` on Windows PowerShell):

```sh
git clone https://github.com/clankerwrangler/snmp-switch.git
cd snmp-switch
./switchlab.sh
```

Or run the short commands directly:

```sh
./switchlab.sh setup     # guided first-time or multi-switch setup
./switchlab.sh up        # start with the active .env profile
./switchlab.sh rebuild   # rebuild image and start
./switchlab.sh update    # pull latest changes and rebuild if updated
./switchlab.sh stop      # stop Switch Lab
```

1. Open `http://localhost:8000` and create the administrator password.
2. Open **SNMP** and select **Set up SNMP** to configure a system object ID and community or SNMPv3 user.
3. For multi-switch labs, choose a multi-switch profile in `./switchlab.sh setup`, then add and connect switches under **Topology**.

By default, Switch Lab binds HTTP `8000`, SNMP UDP `161`, and CoA/Disconnect UDP `3799` on `127.0.0.1`, storing state in `./data` and `./secrets` on the host. Physical lab edits persist automatically; switch settings apply to running-config until you select **Save configuration**.

## Documentation

- [Deployment, multi-switch, native install, and testing](specification/docs/DEPLOYMENT.md)
- [SNMP identity and listener setup](specification/docs/IDENTITY_SETUP.md)
- [RADIUS access, accounting, CoA/Disconnect, and Windows AD CS enrollment](specification/docs/RADIUS.md)
- [Local management accounts and permissions](specification/docs/MANAGEMENT.md)
- [API schema](docs/openapi.json) (interactive docs at `/docs` on a running instance)
- [Technical specification](specification/TECHNICAL_SPECIFICATION.md) and [supported MIB objects](specification/docs/mib-coverage.csv)
- [Formal models and verification](specification/README.md)
- [Contributing guide](CONTRIBUTING.md) and [security policy](SECURITY.md)

## License

Original code, documentation, models, and project assets use the [MIT License](LICENSE). Third-party notices are in [THIRD_PARTY_NOTICES.txt](ui/public/assets/THIRD_PARTY_NOTICES.txt) and `runtime/eap/`.
