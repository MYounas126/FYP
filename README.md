# SentinelFlow

Machine-learning network intrusion detection. Final year project, BS Cyber Security, GIK Institute, 2022-2026.

SentinelFlow sniffs traffic on a network interface and groups the packets into flows. An XGBoost model trained on MITRE ATT&CK-labelled Zeek logs scores each flow. Alerts show up on a React dashboard over a WebSocket.

## What it detects

The classifier has 8 output classes: 7 MITRE ATT&CK tactics, plus `none` for benign traffic.

| Tactic | Technique shown on the alert | Severity |
|---|---|---|
| Credential Access | T1110 Brute Force | critical |
| Defense Evasion | T1070 Indicator Removal | high |
| Exfiltration | T1048 Exfiltration Over Alternative Protocol | critical |
| Initial Access | T1190 Exploit Public-Facing Application | critical |
| Persistence | T1078 Valid Accounts | high |
| Privilege Escalation | T1068 Exploitation for Privilege Escalation | critical |
| Reconnaissance | T1595 Active Scanning | medium |

The model predicts the tactic. The technique and severity are a fixed lookup per tactic. An alert is raised when the predicted class is not `none` and the model's confidence is above 0.5.

## Models

`ml/train.py` trains two models and saves them to `ml/models/`.

**XGBoost classifier** (used for live detection)
- Data: [UWF-ZeekData24](https://datasets.uwf.edu/), Zeek connection logs labelled with MITRE ATT&CK tactics.
- Features (10): `orig_pkts`, `resp_pkts`, `orig_bytes`, `resp_bytes`, `orig_ip_bytes`, `resp_ip_bytes`, `duration`, `missed_bytes`, destination port, source port.
- Classes with fewer than 100 rows are dropped. Stratified 80/20 split, with 5-fold cross-validation on the training part.
- 100 trees, depth 6, learning rate 0.1.
- Trained on 1.9 million flows; 98.8% accuracy on held-out flows.

**Isolation Forest** (trained, not yet in the live path)
- Data: [CESNET-TimeSeries24](https://zenodo.org/records/13382427), hourly traffic statistics per IP address.
- Features (15): flow, packet and byte counts, distinct destination IPs, ports and ASNs, TCP/UDP and direction ratios, average duration and TTL.
- Uses the full dataset if present, sampled to 20,000 IPs to fit in 32 GB of RAM; otherwise the 1,000-IP sample.
- Contamination set to 0.1.

## How live monitoring works

1. Scapy captures packets on the interface you pick. This needs root.
2. Packets are grouped into flows by source and destination IP, ports and protocol, with separate packet and byte counts for each direction. A flow closes after 30 seconds without traffic.
3. A flow is scored when it reaches 5 packets, again every 50 packets, and once more after 5 seconds without traffic or when the capture stops.
4. Scored flows and alerts are pushed to the dashboard over `/api/v1/ws/monitor`.

## Two backends

The backend has two entry points, and they do different things.

| | `app.main_dev` (local) | `app.main` (Docker) |
|---|---|---|
| Live capture and the Network Monitoring panel | Yes | No |
| Storage | In memory, seeded with 50 demo flows | PostgreSQL (TimescaleDB image) and Redis |
| Login | Fixed demo account `admin` / `admin123` | Registered users, JWT, admin and observer roles |
| Models | XGBoost on live flows | Loaded at start-up, not connected to capture |

Use `main_dev` to see detection on real traffic. Don't expose it on a shared network with the demo login.

## Run it locally with live capture

Needs Linux, Python 3.12 and Node.js 20.

Backend, started from `backend/` so it finds `../ml/models`:

```bash
cd backend
python -m venv venv
source venv/bin/activate
pip install -r requirements.txt
sudo venv/bin/python -m uvicorn app.main_dev:app --host 0.0.0.0 --port 8000
```

If it prints `ML models not found, using demo mode`, it could not find the models and every prediction is random.

Frontend, in a second terminal:

```bash
cd frontend
npm install
npm run dev
```

Open http://localhost:3000, log in as `admin` / `admin123`, open the Network Monitoring panel on the dashboard, pick an interface and click Start Monitoring.

To generate scan traffic, run a SYN scan against a host you own or are allowed to test:

```bash
sudo nmap -sS -T4 <target-ip>
```

## Run it with Docker

```bash
docker compose up -d --build
```

- Frontend: http://localhost:3000
- API docs: http://localhost:8000/docs
- PostgreSQL on 5432, Redis on 6379

No `.env` file is needed; `docker-compose.yml` has defaults. Set `POSTGRES_PASSWORD` and `SECRET_KEY` before running it anywhere but your own machine. The Docker backend has no capture service, so the Network Monitoring panel does not work in this mode.

## Train the models

Download the datasets into `ml/data/raw/`:

```
ml/data/raw/cesnet-timeseries24/ip_addresses_sample/agg_1_hour/*.csv
ml/data/raw/uwf-zeekdata24/parquet/*.parquet
```

For the full CESNET set use `ip_addresses_full/agg_1_hour/` instead. UWF CSV files placed directly in `uwf-zeekdata24/` also work.

```bash
cd ml
pip install pandas numpy scikit-learn xgboost joblib pyarrow
python train.py
```

`train.py` only needs the packages above. `ml/requirements.txt` also lists packages for experiments the script does not use. The script keeps its settings in the code; it does not read `configs/training_config.yaml`.

## Repository layout

```
backend/    FastAPI server: app/main.py (Docker), app/main_dev.py (local, live capture),
            app/services/network_capture.py (Scapy flow builder)
frontend/   React 18, TypeScript, Vite, Tailwind, Recharts
ml/         train.py, saved models in ml/models/
docker/     database init script
```

## Known limitations

- Live capture runs only in `main_dev`. The Docker backend has no capture service, and capturing inside a container would also need host networking and the `NET_RAW` capability.
- Live capture drops packets under load. Scapy parses every packet in Python and restarts its capture every second. In a test between two containers on a Docker network, it recorded all 15 small page loads and all three 50 MB downloads, but only 120 of the 1,000 ports in an nmap SYN scan.
- In the same test the model labelled all three 50 MB HTTP downloads (on port 8081) as Credential Access. Large file transfers can raise false alerts.
- Of the 120 scan flows it did capture, the model labelled 99 as Reconnaissance and 21 as `none`.
- One flow can raise several alerts. Each time a flow is scored above the threshold, it adds a new alert and a new row to the traffic list.
- The Isolation Forest is trained and saved but not used on live traffic yet.
- `backend/app/services/email_service.py` can send alert emails, but nothing calls it yet.
- The MITRE technique on each alert is a fixed lookup per tactic, not a prediction.

## Team

- Muhammad Younas
- Muhammad Umar Maqsood
- Shamina Durrani

Supervisor: Dr. Muhammad Zain Siddiqi

Co-supervisors: Dr. Khurram Jadoon, Madam Beenish

GIK Institute of Engineering Sciences and Technology, Topi, Pakistan
