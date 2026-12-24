<div align="center">

# 🛡️ Network IDS Pro

### Capture • Detect • Investigate

**A live network dashboard with a built-in lab for testing what your detector misses.**

**14 simulated scenarios** · **6 dashboard tabs** · **1 Python file**

![Python](https://img.shields.io/badge/Python-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Scapy](https://img.shields.io/badge/Scapy-0E7490?style=for-the-badge)
![Flask](https://img.shields.io/badge/Flask-111827?style=for-the-badge&logo=flask)
![SQLite](https://img.shields.io/badge/SQLite-4338CA?style=for-the-badge&logo=sqlite&logoColor=white)
![Chart.js](https://img.shields.io/badge/Chart.js-9F1239?style=for-the-badge&logo=chartdotjs&logoColor=white)

[Explore the dashboard](#dashboard) · [Try the lab](#lab) · [Run locally](#setup)

</div>

---

## 🔍 What happens when one device knocks on dozens of ports?

From the packet list, you see a series of connection attempts. From the alerts panel, you might see a single warning. **How do you know whether the detector caught the whole pattern?**

Network IDS Pro lets you follow that question from raw traffic to a detection result. Watch packets arrive, inspect suspicious events, then switch to the lab to see how the same detection engine handles synthetic traffic with known labels.

<a id="dashboard"></a>

## 🖥️ Inside the dashboard

| Tab | What you can do |
|---|---|
| 📊 **Overview** | Check traffic counters and see which alert types are most frequent. |
| 📡 **Live Traffic** | Select a network interface and follow incoming packet summaries. |
| 🚨 **Alerts** | Review flagged events and export them as a CSV for further analysis. |
| 📏 **Detection Rules** | Add custom rules and switch individual rules on or off. |
| ⛔ **Blacklist** | Manage the IP addresses the detector should flag. |
| 🧪 **Attack Lab & Evaluation** | Compare simulated events with detections and inspect precision, recall and F1. |

<a id="lab"></a>

## 🧪 The 14-scenario challenge

**Can the detector tell a SYN scan from a flood?** Open **Attack Lab & Evaluation**, reset the lab statistics, then select **Run All**. The lab generates synthetic packets locally, so you can explore the results without starting live capture.

| What changes in the traffic? | Scenarios |
|---|---|
| Connection attempts | SYN scan, TCP port scan, brute force |
| Traffic volume | UDP flood, DoS, TCP reset flood |
| Packet size and addressing | Large ICMP packet, Smurf, IP fragmentation, LAND |
| Local network activity | ARP spoofing, MAC flooding |
| Queries and IP reputation | DNS tunneling, flagged IP address |

### Read the scoreboard

- **Precision** — Of the alerts raised, how many were correct?
- **Recall** — Of the simulated events, how many did the detector catch?
- **F1 score** — How well did it balance precision and recall?

Check **Actual (Simulated) vs Detected** for the largest gap. That scenario is a good place to start investigating. Lab scores describe synthetic traffic and do not establish performance on a live network.

---

## ⚙️ From packet to dashboard

```mermaid
flowchart TD
    A[Live traffic via Scapy] --> C[Detection engine]
    B[Synthetic lab packets] --> C
    C --> D[SQLite alert history]
    C --> E[Traffic statistics]
    D --> F[Flask dashboard]
    E --> F
```

<a id="setup"></a>

## 🚀 Run locally on Windows

Download and extract the repository. Install Python 3.11 or 3.12 and open PowerShell in the folder containing `nids.py`. For live capture on Windows, install [Npcap](https://npcap.com/).

```powershell
py -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
.venv\Scripts\python.exe nids.py
```

Open [the dashboard](http://127.0.0.1:5000). A fresh database uses the public demo login `admin` / `admin123`. Existing databases retain their accounts. Charts require internet access to load Chart.js.

> [!IMPORTANT]
> Keep this demo on localhost. Monitor only networks you have permission to inspect. The app flags suspicious activity and does not block traffic.
>
> Packet capture files can contain private data. To disable file saving, set `SAVE_PCAP = False` in `nids.py` before starting. Keep captures, databases and local settings out of GitHub.

---

<div align="center">

**Every alert starts with a packet. What did yours catch?**

</div>

