# Network IDS Pro

A local network intrusion detection dashboard built with Python, Scapy, Flask and SQLite. View packet summaries, investigate alerts and test detection rules with simulated traffic.

## Features

- Start and stop monitoring on a selected network interface.
- Review alerts and packet counts from the dashboard.
- Manage detection rules and flagged IP addresses.
- Run 14 synthetic scenarios in the lab and compare expected and detected events.
- Review precision, recall and F1 scores for simulated events.
- Export alerts as CSV and view traffic charts. Chart.js loads from a CDN and requires internet access.

## Run on Windows

Install Python 3.11 or 3.12. For live capture on Windows, install [Npcap](https://npcap.com/). Open a terminal in the project folder and run these commands.

```powershell
py -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
.venv\Scripts\python.exe nids.py
```

On a fresh installation, the demo account is `admin` with password `admin123`. This default is public. Use only in a local demo environment and never expose the server to a network. Typed characters stay hidden. Open [the local dashboard](http://127.0.0.1:5000) and sign in as `admin`. Existing databases retain their accounts.

## Privacy

Use only on networks you have permission to monitor. Keep the server on localhost. Packet captures are enabled by default and may contain sensitive information. Set `SAVE_PCAP = False` in `nids.py` before starting to disable capture file saving. Keep the database, captures and generated settings private.
