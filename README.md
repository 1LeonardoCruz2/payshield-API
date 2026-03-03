# ⚡ PayShield Commander

> **A modern REST API & Dashboard for Thales PayShield 10K HSM operations.**

![Python](https://img.shields.io/badge/Python-3.10+-blue?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.100+-green?logo=fastapi&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-yellow)
![HSM](https://img.shields.io/badge/Thales-PayShield%2010K-red)

PayShield Commander wraps the raw PayShield TCP protocol into clean HTTP endpoints with a modern dark-theme dashboard. Stop debugging hex dumps — start managing keys.

---

## Features

- **Generate Keys (A0)** — Triple-DES keys with configurable usage, mode, and exportability
- **Export Keys (A8)** — TR-31 keyblock format for secure transport
- **Import Keys (A6)** — Keyblock import with automatic KCV verification
- **Health Check (NO)** — Real-time firmware info and connectivity diagnostics
- **Batch Operations** — Generate multiple keys in a single call
- **Dark-Theme Dashboard** — Modern SaaS-style UI with live HSM status
- **80+ Error Codes** — Every PayShield error mapped with human-readable descriptions
- **Auto-Generated Docs** — OpenAPI/Swagger at `/docs`
- **Zero Dependencies on External Services** — Pure HSM communication, no vendor lock-in

---

## Architecture

```
payshield-commander/
├── app.py                  # FastAPI entrypoint & endpoints
├── config/
│   ├── settings.py         # Centralized config (env vars + YAML)
│   ├── logger.py           # Dual logging (console + file)
│   ├── hsm.yaml            # HSM connection settings
│   └── index.html          # Dashboard (single-file SaaS UI)
├── engine/
│   ├── connection.py       # TCP socket layer (PayShield protocol)
│   ├── commands.py         # HSM commands (NO, A0, A6, A8)
│   ├── error_codes.py      # 80+ PayShield error codes
│   └── utils.py            # Helpers (byte ops, CSV parsing)
├── .env.example
├── .gitignore
├── requirements.txt
└── LICENSE
```

### Dependency Graph (zero circular imports)

```
config.settings       ← stdlib only
  └── config.logger   ← settings
engine.error_codes    ← logger
engine.connection     ← logger
engine.utils          ← logger, settings
engine.commands       ← connection, utils, error_codes
app.py                ← everything (entrypoint)
```

---

## Quick Start

### 1. Clone & Install

```bash
git clone https://github.com/YOUR_USERNAME/payshield-commander.git
cd payshield-commander
pip install -r requirements.txt
```

### 2. Configure

```bash
cp .env.example .env
# Edit .env with your HSM IP and port
```

Or edit `config/hsm.yaml`:

```yaml
hsm:
  ip: "10.0.0.1"
  port: "1500"
```

### 3. Run

```bash
python app.py
```

- **Dashboard**: http://localhost:8080
- **API Docs**: http://localhost:8080/docs

### 4. (Optional) HTTPS

Place `server.key` and `server.crt` in the project root — auto-detected.

---

## API Reference

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/` | Dashboard UI |
| `GET` | `/checkconnection` | HSM health check (NO command) |
| `GET` | `/generateKey` | Generate key (A0 command) |
| `GET` | `/exportKey` | Export key (A8 command) |
| `GET` | `/importKey` | Import key (A6 command) |
| `GET` | `/log` | View application log |
| `GET` | `/docs` | Swagger / OpenAPI docs |

### Generate Key

```bash
curl "http://localhost:8080/generateKey?key_type=BDK&quantity=3&prefix=MyKey"
```

```json
{
  "success": true,
  "total": 3,
  "generated": 3,
  "keys": [
    {"name": "MyKey0", "key": "S100965...", "kcv": "A1B2C3", "status": "ok"},
    {"name": "MyKey1", "key": "S100965...", "kcv": "D4E5F6", "status": "ok"},
    {"name": "MyKey2", "key": "S100965...", "kcv": "789ABC", "status": "ok"}
  ]
}
```

### Export Key

```bash
curl "http://localhost:8080/exportKey?key=S100965...&mode=KEYBLOCK"
```

### Import Key

```bash
curl "http://localhost:8080/importKey?key=R100...&kcv=A1B2C3&key_usage=B0"
```

---

## PayShield Protocol

```
┌─────────────────────────────────────────────────────┐
│              TCP Message Format                     │
├──────────┬──────────────────────────────────────────┤
│ 2 bytes  │  N bytes                                 │
│ Length    │  [Header "0000"] + [Command] + [Params]  │
│ (Big-E)  │                                          │
└──────────┴──────────────────────────────────────────┘
```

| Command | Response | Description |
|---------|----------|-------------|
| `NO` | `NP` | Perform Diagnostics |
| `A0` | `A1` | Generate a Key |
| `A6` | `A7` | Import a Key |
| `A8` | `A9` | Export a Key |

### Supported Key Types

| Type | Usage | Mode | Description |
|------|-------|------|-------------|
| BDK | B0 | X | Base Derivation Key |
| ZPK | 72 | N | Zone PIN Key |
| ZEK | 22 | N | Zone Encryption Key |
| ZAK | M3 | N | Zone Authentication Key |
| LMK | 52 | N | Local Master Key |

---

## Configuration

| Variable | Default | Description |
|----------|---------|-------------|
| `HSM_IP` | `10.0.0.1` | PayShield IP address |
| `HSM_PORT` | `1500` | PayShield TCP port |
| `SERVER_HOST` | `0.0.0.0` | API listen address |
| `SERVER_PORT` | `8080` | API listen port |

---

## Tech Stack

- **Python 3.10+** with type hints
- **FastAPI** — async web framework
- **Uvicorn** — ASGI server
- **PyYAML** — config management
- **Pandas** — CSV batch processing

---

## License

MIT — see [LICENSE](LICENSE).

---

*Built for HSM engineers who deserve better tools than raw TCP debugging.*
