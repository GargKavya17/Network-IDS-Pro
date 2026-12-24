# nids.py  -  Network IDS Pro (single file): Scapy detection engine + Flask dashboard + SQLite
import os, io, csv, time, json, html, random, secrets, sqlite3, threading, datetime, ipaddress, webbrowser
from collections import defaultdict, deque, Counter
from functools import wraps

from flask import Flask, request, session, redirect, jsonify, Response
from werkzeug.security import generate_password_hash, check_password_hash
from scapy.all import (AsyncSniffer, IP, TCP, UDP, ICMP, ARP, Ether, Raw, ICMPv6EchoRequest,
                       IPv6, DNS, DNSQR, get_if_list, wrpcap)
try:
    import psutil
except ImportError:
    psutil = None

BASE = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE, "ids.db")
CONFIG_PATH = os.path.join(BASE, "config.txt")
STATS_PATH = os.path.join(BASE, "stats.json")
PCAP_PATH = os.path.join(BASE, "capture.pcap")
SAVE_PCAP = True

# ----------------------------------------------------------------- CONFIG
CFG = dict(MAC_FLOOD_WINDOW=10, MAC_FLOOD_THRESHOLD=50, ICMP_SMURF_THRESHOLD=10, ICMP_SMURF_WINDOW=5,
           FRAG_THRESHOLD=10, FRAG_WINDOW=5, RST_FLOOD_THRESHOLD=100, RST_WINDOW_SECONDS=1,
           UDP_THRESHOLD=100, UDP_TIME_WINDOW=5, QUERY_RATE_THRESHOLD=20, TIME_WINDOW_DNS=60,
           ICMP_LARGE_THRESHOLD=1000, ICMP_ALERT_LIMIT=5, ICMP_ALERT_WINDOW=7, SYN_THRESHOLD=30,
           TIME_WINDOW=6, MAX_PACKETS_PER_SECOND=10, PACKET_RATE_THRESHOLD_DOS=300,
           RATE_TIME_WINDOW_DOS=1, TCP_SCAN_WINDOW=10, TCP_SCAN_THRESHOLD=15,
           BRUTE_THRESHOLD=10, BRUTE_WINDOW=30, DEDUP_SECONDS=30)
if os.path.exists(CONFIG_PATH):
    for line in open(CONFIG_PATH):
        if "=" in line and not line.startswith("#"):
            k, v = line.strip().split("=", 1)
            try:
                CFG[k.strip()] = int(v)
            except ValueError:
                pass
else:
    with open(CONFIG_PATH, "w") as f:
        for k, v in CFG.items():
            f.write(f"{k}={v}\n")

SEVERITY = {"DoS": "High", "UDP Flood": "High", "TCP RST Flood": "High", "Smurf Attack": "High",
            "Land Attack": "High", "ARP Spoofing": "High", "DNS Tunneling": "High",
            "Malicious IP": "High", "Large ICMP Packet": "High", "MAC Flooding": "High",
            "SYN Scan": "Medium", "TCP Port Scan": "Medium", "Brute Force": "Medium",
            "IP Fragmentation": "Medium", "Rule Based": "Medium"}
BRUTE_PORTS = {21, 22, 23, 25, 110, 143, 3306, 3389, 5900}

# ----------------------------------------------------------------- DATABASE
db_lock = threading.RLock()
conn = sqlite3.connect(DB_PATH, check_same_thread=False)
conn.row_factory = sqlite3.Row

def q(sql, args=(), one=False, commit=False):
    with db_lock:
        cur = conn.execute(sql, args)
        if commit:
            conn.commit()
        rows = cur.fetchall()
    return (rows[0] if rows else None) if one else rows

def init_db():
    with db_lock:
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL, password TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS alerts(id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL, attack_type TEXT, severity TEXT, src_ip TEXT, message TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS malicious_ips(id INTEGER PRIMARY KEY AUTOINCREMENT, ip_address TEXT UNIQUE NOT NULL, description TEXT);
        CREATE TABLE IF NOT EXISTS rules(id INTEGER PRIMARY KEY AUTOINCREMENT, protocol TEXT NOT NULL, src_ip TEXT DEFAULT '*', dst_ip TEXT DEFAULT '*',
            src_port TEXT DEFAULT '*', dst_port TEXT DEFAULT '*', tcp_flags TEXT DEFAULT '*', message TEXT NOT NULL, enabled INTEGER DEFAULT 1);
        """)
        conn.commit()
    if not q("SELECT 1 FROM users LIMIT 1", one=True):
        q("INSERT INTO users(username,password) VALUES(?,?)", ("admin", generate_password_hash("admin123")), commit=True)
        print("[INFO] Default user created -> admin / admin123")

MAL_IPS, RULES = {}, []
def reload_ips():
    global MAL_IPS
    MAL_IPS = {r["ip_address"]: r["description"] for r in q("SELECT * FROM malicious_ips")}
def reload_rules():
    global RULES
    RULES = [dict(r) for r in q("SELECT * FROM rules WHERE enabled=1")]

# ----------------------------------------------------------------- STATS
class Stats:
    def __init__(self):
        self.lock = threading.Lock()
        self.reset()

    def reset(self):
        with self.lock:
            self.total_packets = self.total_bytes = self.total_alerts = 0
            self.protocols, self.attacks, self.severity = Counter(), Counter(), Counter()
            self.talkers, self.truth = Counter(), Counter()
            self.pkt_tl, self.alert_tl = Counter(), Counter()
            self.started = time.time()

    def log_packet(self, proto, size, src):
        with self.lock:
            self.total_packets += 1
            self.total_bytes += size
            self.protocols[proto] += 1
            if src:
                self.talkers[src] += 1
            t = int(time.time())
            self.pkt_tl[t] += 1
            if len(self.pkt_tl) > 400:
                for k in [k for k in self.pkt_tl if k < t - 200]:
                    del self.pkt_tl[k]
                for k in [k for k in self.alert_tl if k < t - 200]:
                    del self.alert_tl[k]
            if len(self.talkers) > 5000:
                self.talkers = Counter(dict(self.talkers.most_common(500)))

    def log_alert(self, kind, sev):
        with self.lock:
            self.total_alerts += 1
            self.attacks[kind] += 1
            self.severity[sev] += 1
            self.alert_tl[int(time.time())] += 1

    def add_truth(self, kind):
        with self.lock:
            self.truth[kind] += 1

    def metrics(self):
        if not self.truth:
            return None
        TP = FP = FN = 0
        for k in set(self.truth) | set(self.attacks):
            a, d = self.truth.get(k, 0), self.attacks.get(k, 0)
            TP += min(a, d); FP += max(d - a, 0); FN += max(a - d, 0)
        p = TP / (TP + FP) if TP + FP else 0
        r = TP / (TP + FN) if TP + FN else 0
        f1 = 2 * p * r / (p + r) if p + r else 0
        acc = TP / (TP + FP + FN) if TP + FP + FN else 0
        return dict(TP=TP, FP=FP, FN=FN, precision=round(p, 3), recall=round(r, 3), f1=round(f1, 3), accuracy=round(acc, 3))

    def snapshot(self):
        with self.lock:
            now = int(time.time())
            secs = range(now - 59, now + 1)
            pk = [self.pkt_tl.get(s, 0) for s in secs]
            return dict(total_packets=self.total_packets, total_bytes=self.total_bytes,
                        total_alerts=self.total_alerts, protocols=dict(self.protocols),
                        attack_counts=dict(self.attacks), severity=dict(self.severity),
                        top_talkers=self.talkers.most_common(8), ground_truth=dict(self.truth),
                        metrics=self.metrics(), uptime=int(time.time() - self.started),
                        pps=round(sum(pk[-5:]) / 5, 1),
                        timeline=dict(labels=[time.strftime("%H:%M:%S", time.localtime(s)) for s in secs],
                                      packets=pk, alerts=[self.alert_tl.get(s, 0) for s in secs]))

    def save(self):
        try:
            d = self.snapshot()
            d.pop("timeline")
            json.dump(d, open(STATS_PATH, "w"))
        except Exception as e:
            print("[WARN] stats save failed:", e)

stats = Stats()

# ----------------------------------------------------------------- ALERTING
dedup = {}
def raise_alert(kind, msg, src=None, key=None):
    key = key or (kind, src or msg[:60])
    now = time.time()
    if dedup.get(key, 0) > now:
        return
    if len(dedup) > 5000:
        for k in [k for k, v in dedup.items() if v < now]:
            del dedup[k]
    dedup[key] = now + CFG["DEDUP_SECONDS"]
    sev = SEVERITY.get(kind, "Medium")
    ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    q("INSERT INTO alerts(timestamp,attack_type,severity,src_ip,message) VALUES(?,?,?,?,?)",
      (ts, kind, sev, src, msg), commit=True)
    stats.log_alert(kind, sev)
    print(f"\033[91m[ALERT][{sev}] {kind}: {msg}\033[0m")

# ----------------------------------------------------------------- DETECTION ENGINE
detect_lock = threading.Lock()
feed, feed_lock, feed_id = deque(maxlen=300), threading.Lock(), 0
feed_sec, feed_cnt = 0, 0
pcap_buf = []

syn_log = defaultdict(deque); scan_log = defaultdict(deque); brute_log = defaultdict(deque)
udp_log = defaultdict(deque); rate_log = defaultdict(deque); rst_log = defaultdict(deque)
frag_log = defaultdict(deque); dns_log = defaultdict(deque)
smurf_log, icmp_big = deque(), deque()
mac_last, arp_table = {}, {}

def slide(dq, now, window):
    while dq and now - dq[0] > window:
        dq.popleft()

def rule_match(r, proto, src, dst, sp, dp, flags):
    if r["protocol"] != proto:
        return False
    for want, have in ((r["src_ip"], src), (r["dst_ip"], dst), (r["src_port"], sp), (r["dst_port"], dp)):
        if want != "*" and str(have) != want:
            return False
    if proto == "tcp" and r["tcp_flags"] != "*" and str(flags) != r["tcp_flags"].upper():
        return False
    return True

def process_packet(pkt, now=None, record=True):
    now = now or time.time()
    with detect_lock:
        try:
            _process(pkt, now, record)
        except Exception as e:
            print("[WARN] packet skipped:", e)

def _process(pkt, now, record):
    global feed_sec, feed_cnt, feed_id
    size = len(pkt)
    ip = pkt[IP] if pkt.haslayer(IP) else None
    tcp = pkt[TCP] if pkt.haslayer(TCP) else None
    udp = pkt[UDP] if pkt.haslayer(UDP) else None
    icmp = pkt[ICMP] if pkt.haslayer(ICMP) else None
    arp = pkt[ARP] if pkt.haslayer(ARP) else None
    eth = pkt[Ether] if pkt.haslayer(Ether) else None
    dnsq = pkt.haslayer(DNSQR)

    if dnsq: proto = "DNS"
    elif tcp: proto = "TCP"
    elif udp: proto = "UDP"
    elif icmp or pkt.haslayer(ICMPv6EchoRequest): proto = "ICMP"
    elif arp: proto = "ARP"
    elif ip: proto = "IP"
    else: proto = "Other"
    src = ip.src if ip else (arp.psrc if arp else None)
    stats.log_packet(proto, size, src)

    # live feed (rate limited like original MAX_PACKETS_PER_SECOND)
    sec = int(time.time())
    if sec != feed_sec:
        feed_sec, feed_cnt = sec, 0
    if feed_cnt < CFG["MAX_PACKETS_PER_SECOND"]:
        feed_cnt += 1
        feed_id += 1
        s = ip.src if ip else (arp.psrc if arp else (eth.src if eth else "-"))
        d = ip.dst if ip else (arp.pdst if arp else (eth.dst if eth else "-"))
        with feed_lock:
            feed.append(dict(id=feed_id, time=time.strftime("%H:%M:%S"), src=s, dst=d, proto=proto,
                             size=size, summary=pkt.summary()[:110]))
        if record and SAVE_PCAP:
            pcap_buf.append(pkt)
            if len(pcap_buf) >= 20:
                try:
                    wrpcap(PCAP_PATH, pcap_buf, append=True)
                except Exception:
                    pass
                pcap_buf.clear()

    # ---- custom rules (DB)
    l4 = tcp or udp
    if ip and l4:
        pname = "tcp" if tcp else "udp"
        for r in RULES:
            if rule_match(r, pname, ip.src, ip.dst, l4.sport, l4.dport, tcp.flags if tcp else ""):
                raise_alert("Rule Based", f"[{pname.upper()}] {r['message']} | {ip.src}:{l4.sport} -> {ip.dst}:{l4.dport}",
                            ip.src, key=("rule", r["id"], ip.src))
                break

    # ---- malicious IP
    if ip:
        for role, a in (("source", ip.src), ("destination", ip.dst)):
            if a in MAL_IPS:
                raise_alert("Malicious IP", f"Malicious {role} IP {a} ({MAL_IPS[a]})", a, key=("mal", a, role))

    # ---- DoS packet rate
    if ip:
        dq = rate_log[ip.src]; dq.append(now); slide(dq, now, CFG["RATE_TIME_WINDOW_DOS"])
        if len(dq) > CFG["PACKET_RATE_THRESHOLD_DOS"]:
            raise_alert("DoS", f"High packet rate from {ip.src}: {len(dq)} packets in {CFG['RATE_TIME_WINDOW_DOS']}s", ip.src)
            dq.clear()

    # ---- TCP based
    if ip and tcp:
        flags = int(tcp.flags)
        if ip.src == ip.dst and tcp.sport == tcp.dport:
            raise_alert("Land Attack", f"Source and destination identical ({ip.src}:{tcp.sport})", ip.src)
        if flags == 0x02:  # pure SYN
            dq = syn_log[ip.src]; dq.append(now); slide(dq, now, CFG["TIME_WINDOW"])
            if len(dq) > CFG["SYN_THRESHOLD"]:
                raise_alert("SYN Scan", f"Possible SYN scan from {ip.src} ({len(dq)} SYNs in {CFG['TIME_WINDOW']}s)", ip.src)
                dq.clear()
            key = (ip.src, ip.dst)
            sl = scan_log[key]; sl.append((tcp.dport, now))
            while sl and now - sl[0][1] > CFG["TCP_SCAN_WINDOW"]:
                sl.popleft()
            ports = {p for p, _ in sl}
            if len(ports) > CFG["TCP_SCAN_THRESHOLD"]:
                raise_alert("TCP Port Scan", f"Port scan from {ip.src} to {ip.dst} on {len(ports)} ports: {sorted(ports)[:20]}", ip.src)
                sl.clear()
            if tcp.dport in BRUTE_PORTS:
                bk = (ip.src, ip.dst, tcp.dport)
                bd = brute_log[bk]; bd.append(now); slide(bd, now, CFG["BRUTE_WINDOW"])
                if len(bd) > CFG["BRUTE_THRESHOLD"]:
                    raise_alert("Brute Force", f"Possible brute force on {ip.dst}:{tcp.dport} from {ip.src} ({len(bd)} attempts in {CFG['BRUTE_WINDOW']}s)", ip.src)
                    bd.clear()
        if flags & 0x04:  # RST
            dq = rst_log[ip.src]; dq.append(now); slide(dq, now, CFG["RST_WINDOW_SECONDS"])
            if len(dq) > CFG["RST_FLOOD_THRESHOLD"]:
                raise_alert("TCP RST Flood", f"RST flood from {ip.src}: {len(dq)} RSTs in {CFG['RST_WINDOW_SECONDS']}s", ip.src)
                dq.clear()

    # ---- UDP flood + DNS tunneling
    if ip and udp:
        dq = udp_log[ip.src]; dq.append(now); slide(dq, now, CFG["UDP_TIME_WINDOW"])
        if len(dq) > CFG["UDP_THRESHOLD"]:
            raise_alert("UDP Flood", f"UDP flood/port scan from {ip.src}: {len(dq)} packets in {CFG['UDP_TIME_WINDOW']}s", ip.src)
            dq.clear()
        if dnsq and udp.dport == 53:
            domain = pkt[DNSQR].qname.decode(errors="ignore").strip(".")
            dd = dns_log[domain]; dd.append(now); slide(dd, now, CFG["TIME_WINDOW_DNS"])
            if any(len(l) > 50 for l in domain.split(".")) or len(dd) > CFG["QUERY_RATE_THRESHOLD"]:
                raise_alert("DNS Tunneling", f"Possible DNS tunneling: {domain[:80]} (count {len(dd)})", ip.src, key=("dns", domain[:60], ip.src))

    # ---- ICMP based
    if ip and icmp:
        if size > CFG["ICMP_LARGE_THRESHOLD"]:
            icmp_big.append(now); slide(icmp_big, now, CFG["ICMP_ALERT_WINDOW"])
            if len(icmp_big) > CFG["ICMP_ALERT_LIMIT"]:
                raise_alert("Large ICMP Packet", f"{len(icmp_big)} large ICMP packets in {CFG['ICMP_ALERT_WINDOW']}s, latest {ip.src} -> {ip.dst} ({size} bytes)", ip.src)
                icmp_big.clear()
        if icmp.type == 8 and (ip.dst.endswith(".255") or ip.dst.endswith(".0")):
            smurf_log.append(now); slide(smurf_log, now, CFG["ICMP_SMURF_WINDOW"])
            if len(smurf_log) > CFG["ICMP_SMURF_THRESHOLD"]:
                raise_alert("Smurf Attack", f"{len(smurf_log)} ICMP echo requests to broadcast in {CFG['ICMP_SMURF_WINDOW']}s, latest from {ip.src}", ip.src)
                smurf_log.clear()
    if pkt.haslayer(ICMPv6EchoRequest) and pkt.haslayer(IPv6) and size > CFG["ICMP_LARGE_THRESHOLD"]:
        raise_alert("Large ICMP Packet", f"Large ICMPv6 packet {pkt[IPv6].src} -> {pkt[IPv6].dst} ({size} bytes)", pkt[IPv6].src)

    # ---- IP fragmentation
    if ip and (int(ip.flags) & 1 or ip.frag > 0):
        dq = frag_log[ip.src]; dq.append(now); slide(dq, now, CFG["FRAG_WINDOW"])
        if len(dq) > CFG["FRAG_THRESHOLD"]:
            raise_alert("IP Fragmentation", f"Possible fragmentation attack from {ip.src}: {len(dq)} fragments in {CFG['FRAG_WINDOW']}s", ip.src)
            dq.clear()

    # ---- ARP spoofing
    if arp and arp.op == 2:
        if arp.psrc in arp_table and arp_table[arp.psrc] != arp.hwsrc:
            raise_alert("ARP Spoofing", f"IP {arp.psrc} now claims MAC {arp.hwsrc} (was {arp_table[arp.psrc]})", arp.psrc)
        else:
            arp_table.setdefault(arp.psrc, arp.hwsrc)

    # ---- MAC flooding (many different source MACs in a short window)
    if eth and ip:
        mac_last[eth.src] = now
        if len(mac_last) > CFG["MAC_FLOOD_THRESHOLD"]:
            for m in [m for m, t in mac_last.items() if now - t > CFG["MAC_FLOOD_WINDOW"]]:
                del mac_last[m]
            if len(mac_last) > CFG["MAC_FLOOD_THRESHOLD"]:
                raise_alert("MAC Flooding", f"{len(mac_last)} unique source MACs in {CFG['MAC_FLOOD_WINDOW']}s (latest via {ip.src})", ip.src)
                mac_last.clear()

# ----------------------------------------------------------------- CAPTURE CONTROL
sniffer, capturing, capture_ifaces = None, False, []
attack_stop_mode = False
SCAN_SIM_KEYS = {"syn", "portscan"}

def list_ifaces():
    out = []
    if psutil:
        for name, addrs in psutil.net_if_addrs().items():
            ipv4 = next((a.address for a in addrs if a.family.name == "AF_INET"), "No IP")
            out.append(dict(name=name, label=f"{name} ({ipv4})"))
    else:
        out = [dict(name=n, label=n) for n in get_if_list()]
    return out

def start_capture(ifaces):
    global sniffer, capturing, capture_ifaces
    if capturing:
        return False, "Capture already running"
    reload_rules(); reload_ips()
    try:
        if SAVE_PCAP and os.path.exists(PCAP_PATH):
            os.remove(PCAP_PATH)
        sniffer = AsyncSniffer(iface=ifaces, prn=process_packet, store=False)
        sniffer.start()
        time.sleep(0.7)
        if not sniffer.thread.is_alive():
            return False, "Sniffer failed to start. Run as Administrator/root (and install Npcap on Windows)."
    except Exception as e:
        return False, f"Could not start capture: {e}"
    capturing, capture_ifaces = True, ifaces
    return True, "Shield activated"

def stop_capture():
    global sniffer, capturing, capture_ifaces
    try:
        if sniffer:
            sniffer.stop()
    except Exception:
        pass
    capturing, capture_ifaces = False, []
    stats.save()

# ----------------------------------------------------------------- ATTACK SIMULATOR (no admin needed)
V = "192.168.1.10"
def rip(): return f"198.51.100.{random.randint(2, 250)}"
def rlan(): return f"192.168.1.{random.randint(20, 200)}"

def sim_syn():
    s = rip(); return "SYN Scan", [IP(src=s, dst=V)/TCP(sport=40000, dport=80, flags="S") for _ in range(50)], 0.02
def sim_portscan():
    s = rip(); return "TCP Port Scan", [IP(src=s, dst=V)/TCP(sport=40000, dport=1000+i, flags="S") for i in range(20)], 0.05
def sim_brute():
    s = rip(); return "Brute Force", [IP(src=s, dst=V)/TCP(sport=40000+i, dport=22, flags="S") for i in range(12)], 0.5
def sim_udp():
    s = rip(); return "UDP Flood", [IP(src=s, dst=V)/UDP(sport=5000, dport=9999)/Raw(b"x"*20) for _ in range(150)], 0.005
def sim_dos():
    s = rip(); return "DoS", [IP(src=s, dst=V)/TCP(sport=50000, dport=80, flags="A") for _ in range(400)], 0.002
def sim_rst():
    s = rip(); return "TCP RST Flood", [IP(src=s, dst=V)/TCP(sport=50000, dport=80, flags="R") for _ in range(120)], 0.005
def sim_icmp():
    s = rip(); return "Large ICMP Packet", [IP(src=s, dst=V)/ICMP()/Raw(b"A"*1200) for _ in range(8)], 0.2
def sim_smurf():
    s = rip(); return "Smurf Attack", [IP(src=s, dst="192.168.1.255")/ICMP(type=8) for _ in range(12)], 0.1
def sim_frag():
    s = rip(); return "IP Fragmentation", [IP(src=s, dst=V, flags="MF", frag=i+1)/Raw(b"x"*8) for i in range(15)], 0.05
def sim_land():
    s = rip(); return "Land Attack", [IP(src=s, dst=s)/TCP(sport=445, dport=445, flags="S")], 0.01
def sim_arp():
    ipx = rlan()
    return "ARP Spoofing", [ARP(op=2, psrc=ipx, hwsrc="aa:aa:aa:aa:aa:01"), ARP(op=2, psrc=ipx, hwsrc="de:ad:be:ef:00:02")], 0.1
def sim_dns():
    s = rip(); name = "".join(random.choices("abcdefghijklmnopqrstuvwxyz0123456789", k=60)) + ".evil-c2.com"
    return "DNS Tunneling", [IP(src=s, dst="8.8.8.8")/UDP(sport=33000, dport=53)/DNS(rd=1, qd=DNSQR(qname=name))], 0.01
def sim_mac():
    s = rip()
    return "MAC Flooding", [Ether(src="02:00:00:00:%02x:%02x" % (i // 256, i % 256))/IP(src=s, dst=V)/TCP(sport=1234, dport=80, flags="A") for i in range(60)], 0.05
def sim_mal():
    bad = "203.0.113.66"
    if not q("SELECT 1 FROM malicious_ips WHERE ip_address=?", (bad,), one=True):
        q("INSERT INTO malicious_ips(ip_address,description) VALUES(?,?)", (bad, "Demo botnet C2"), commit=True)
    reload_ips()
    dedup.pop(("mal", bad, "source"), None)
    return "Malicious IP", [IP(src=bad, dst=V)/TCP(sport=4444, dport=80, flags="A")], 0.01

SIM = {"syn": sim_syn, "portscan": sim_portscan, "brute": sim_brute, "udp": sim_udp, "dos": sim_dos,
       "rst": sim_rst, "icmp": sim_icmp, "smurf": sim_smurf, "frag": sim_frag, "land": sim_land,
       "arp": sim_arp, "dns": sim_dns, "mac": sim_mac, "mal": sim_mal}

def run_sim(name):
    # The stop button blocks attack scenarios only. SYN and TCP port scan
    # simulations deliberately remain available.
    names = list(SIM) if name == "all" else [name]
    for n in names:
        if attack_stop_mode and n not in SCAN_SIM_KEYS:
            continue
        kind, pkts, step = SIM[n]()
        stats.add_truth(kind)
        t = time.time()
        for p in pkts:
            if attack_stop_mode and n not in SCAN_SIM_KEYS:
                break
            t += step
            process_packet(p, now=t, record=False)
            time.sleep(0.001)
        time.sleep(0.2)

# ----------------------------------------------------------------- FLASK APP
app = Flask(__name__)
app.secret_key = secrets.token_hex(16)

def login_required(f):
    @wraps(f)
    def w(*a, **k):
        if "user" not in session:
            if request.path.startswith("/api/"):
                return jsonify(error="auth"), 401
            return redirect("/")
        return f(*a, **k)
    return w

@app.route("/", methods=["GET", "POST"])
def login():
    msg = ""
    if request.method == "POST":
        u = q("SELECT * FROM users WHERE username=?", (request.form.get("username", ""),), one=True)
        if u and check_password_hash(u["password"], request.form.get("password", "")):
            session["user"] = u["username"]
            return redirect("/dashboard")
        msg = "Invalid credentials"
    return LOGIN_HTML.replace("__MSG__", html.escape(msg))

@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")

@app.route("/dashboard")
@login_required
def dashboard():
    return DASH_HTML.replace("__USER__", html.escape(session["user"]))

@app.route("/api/stats")
@login_required
def api_stats():
    d = stats.snapshot()
    d.update(capturing=capturing, active_ifaces=capture_ifaces, attacks_stopped=attack_stop_mode)
    return jsonify(d)

@app.route("/api/stats/reset", methods=["POST"])
@login_required
def api_stats_reset():
    stats.reset()
    return jsonify(ok=True)

@app.route("/api/interfaces")
@login_required
def api_ifaces():
    return jsonify(list_ifaces())

@app.route("/api/capture/start", methods=["POST"])
@login_required
def api_start():
    ifaces = (request.get_json(silent=True) or {}).get("interfaces", [])
    if not ifaces:
        return jsonify(ok=False, message="Select at least one interface"), 400
    ok, msg = start_capture(ifaces)
    return jsonify(ok=ok, message=msg)

@app.route("/api/capture/stop", methods=["POST"])
@login_required
def api_stop():
    stop_capture()
    return jsonify(ok=True, message="Shield deactivated")

@app.route("/api/packets")
@login_required
def api_packets():
    since = int(request.args.get("since", 0))
    with feed_lock:
        out = [p for p in feed if p["id"] > since]
    return jsonify(out[-100:])

@app.route("/api/alerts")
@login_required
def api_alerts():
    lim = min(int(request.args.get("limit", 200)), 1000)
    return jsonify([dict(r) for r in q("SELECT * FROM alerts ORDER BY id DESC LIMIT ?", (lim,))])

@app.route("/api/alerts/clear", methods=["POST"])
@login_required
def api_alerts_clear():
    q("DELETE FROM alerts", commit=True)
    return jsonify(ok=True)

@app.route("/api/alerts/export")
@login_required
def api_alerts_export():
    buf = io.StringIO(); w = csv.writer(buf)
    w.writerow(["id", "timestamp", "attack_type", "severity", "src_ip", "message"])
    for r in q("SELECT * FROM alerts ORDER BY id DESC"):
        w.writerow([r["id"], r["timestamp"], r["attack_type"], r["severity"], r["src_ip"], r["message"]])
    return Response(buf.getvalue(), mimetype="text/csv", headers={"Content-Disposition": "attachment; filename=alerts.csv"})

@app.route("/api/ips", methods=["GET", "POST"])
@login_required
def api_ips():
    if request.method == "POST":
        d = request.get_json(silent=True) or {}
        try:
            ipaddress.ip_address(d.get("ip", "").strip())
        except ValueError:
            return jsonify(ok=False, message="Invalid IP address"), 400
        try:
            q("INSERT INTO malicious_ips(ip_address,description) VALUES(?,?)", (d["ip"].strip(), d.get("desc", "").strip()), commit=True)
        except sqlite3.IntegrityError:
            return jsonify(ok=False, message="IP already in blacklist"), 400
        reload_ips()
        return jsonify(ok=True)
    return jsonify([dict(r) for r in q("SELECT * FROM malicious_ips ORDER BY id DESC")])

@app.route("/api/ips/<int:i>", methods=["DELETE"])
@login_required
def api_ip_del(i):
    q("DELETE FROM malicious_ips WHERE id=?", (i,), commit=True); reload_ips()
    return jsonify(ok=True)

@app.route("/api/rules", methods=["GET", "POST"])
@login_required
def api_rules():
    if request.method == "POST":
        d = request.get_json(silent=True) or {}
        proto = (d.get("protocol") or "").lower()
        msg = (d.get("message") or "").strip()
        if proto not in ("tcp", "udp") or not msg:
            return jsonify(ok=False, message="Protocol (tcp/udp) and message are required"), 400
        f = lambda k: (d.get(k) or "").strip() or "*"
        q("INSERT INTO rules(protocol,src_ip,dst_ip,src_port,dst_port,tcp_flags,message) VALUES(?,?,?,?,?,?,?)",
          (proto, f("src_ip"), f("dst_ip"), f("src_port"), f("dst_port"), f("tcp_flags").upper() if proto == "tcp" else "*", msg), commit=True)
        reload_rules()
        return jsonify(ok=True)
    return jsonify([dict(r) for r in q("SELECT * FROM rules ORDER BY id DESC")])

@app.route("/api/rules/<int:i>", methods=["DELETE"])
@login_required
def api_rule_del(i):
    q("DELETE FROM rules WHERE id=?", (i,), commit=True); reload_rules()
    return jsonify(ok=True)

@app.route("/api/rules/<int:i>/toggle", methods=["POST"])
@login_required
def api_rule_toggle(i):
    q("UPDATE rules SET enabled=1-enabled WHERE id=?", (i,), commit=True); reload_rules()
    return jsonify(ok=True)

@app.route("/api/mode/live-only", methods=["POST"])
@login_required
def api_stop_simulated_attacks():
    global attack_stop_mode
    attack_stop_mode = True
    return jsonify(ok=True, attacks_stopped=True,
                   message="Simulated attacks stopped. SYN Scan and TCP Port Scan remain enabled.")

@app.route("/api/simulate", methods=["POST"])
@login_required
def api_sim():
    name = (request.get_json(silent=True) or {}).get("scenario", "")
    if name != "all" and name not in SIM:
        return jsonify(ok=False, message="Unknown scenario"), 400
    if attack_stop_mode and name not in SCAN_SIM_KEYS and name != "all":
        return jsonify(ok=False, message="Simulated attacks are stopped. SYN Scan and TCP Port Scan are still available."), 403
    threading.Thread(target=run_sim, args=(name,), daemon=True).start()
    return jsonify(ok=True, message=("Running available scans only." if attack_stop_mode and name == "all" else "Started."))

# ----------------------------------------------------------------- HTML
LOGIN_HTML = r"""<!DOCTYPE html><html><head><meta charset="UTF-8"><title>NIDS Login</title>
<style>body{margin:0;height:100vh;display:flex;align-items:center;justify-content:center;background:radial-gradient(circle at 30% 20%,#0f2a44,#020617);font-family:Segoe UI,Arial,sans-serif;color:#f8fafc}
.box{background:#1e293b;border:1px solid #334155;border-radius:16px;padding:36px 32px;width:320px;box-shadow:0 20px 50px #0008}
h2{text-align:center;margin:0 0 6px;color:#38bdf8}p{text-align:center;margin:0 0 22px;color:#94a3b8;font-size:13px}
input{width:100%;box-sizing:border-box;padding:11px;margin-bottom:14px;background:#0f172a;border:1px solid #334155;border-radius:8px;color:#fff}
button{width:100%;padding:11px;background:#38bdf8;border:0;border-radius:8px;font-weight:700;cursor:pointer}.err{color:#f87171;text-align:center;font-size:13px;margin-bottom:10px}</style></head>
<body><form class="box" method="POST"><h2>🛡️ Network IDS Pro</h2><p>Sign in to the security dashboard</p>
<div class="err">__MSG__</div><input name="username" placeholder="Username" required><input name="password" type="password" placeholder="Password" required>
<button>LOGIN</button></form></body></html>"""

DASH_HTML = r"""<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Network IDS Pro | Dashboard</title>
<script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.1/dist/chart.umd.min.js"></script>
<style>
:root{--bg:#020617;--side:#0f172a;--panel:#1e293b;--acc:#38bdf8;--red:#ef4444;--green:#10b981;--amber:#f59e0b;--txt:#f8fafc;--dim:#94a3b8;--bd:#334155}
*{box-sizing:border-box;margin:0;padding:0}body{font-family:Segoe UI,Inter,Arial,sans-serif;background:var(--bg);color:var(--txt);display:flex;height:100vh;overflow:hidden}
nav{width:260px;background:var(--side);border-right:1px solid var(--bd);padding:20px;display:flex;flex-direction:column;gap:6px;overflow-y:auto}
.logo{font-size:1.25rem;font-weight:800;color:var(--acc);text-align:center;margin-bottom:16px}
.tab{background:none;border:0;color:var(--dim);text-align:left;padding:10px 12px;border-radius:8px;cursor:pointer;font-size:.9rem}
.tab:hover{background:#ffffff0a}.tab.active{background:#38bdf822;color:var(--acc);font-weight:600}
.cap{margin-top:14px;padding-top:14px;border-top:1px solid var(--bd)}.cap h4{font-size:.7rem;color:var(--dim);margin-bottom:8px;letter-spacing:.08em}
.iface{display:flex;gap:8px;align-items:center;padding:7px 9px;background:#02061788;border:1px solid var(--bd);border-radius:8px;margin-bottom:6px;font-size:.75rem;cursor:pointer}
#ifaces{max-height:180px;overflow-y:auto}
.btn{padding:9px 14px;border-radius:8px;border:0;font-weight:700;cursor:pointer;font-size:.8rem}
.b-pri{background:var(--acc);color:#000}.b-red{background:var(--red);color:#fff}.b-ghost{background:none;border:1px solid var(--bd);color:var(--txt)}.b-grn{background:var(--green);color:#fff}
.w100{width:100%}.user{margin-top:auto;font-size:.8rem;color:var(--dim);padding-top:14px}.user a{color:var(--acc);text-decoration:none}
main{flex:1;padding:22px 26px;overflow-y:auto}section{display:none}section.active{display:block}
h2{font-size:1.15rem;margin-bottom:14px}.grid{display:grid;gap:14px}.kpis{grid-template-columns:repeat(6,1fr);margin-bottom:14px}
.kpi,.panel{background:var(--panel);border:1px solid var(--bd);border-radius:14px;padding:16px}
.kpi span{font-size:.68rem;color:var(--dim);text-transform:uppercase;letter-spacing:.06em}.kpi h3{font-size:1.45rem;margin-top:6px}
.panel h3{font-size:.85rem;color:var(--dim);margin-bottom:10px;font-weight:600}.ch{position:relative;height:250px}
.g2{grid-template-columns:2fr 1fr}.g3{grid-template-columns:1fr 1fr 1fr}.g22{grid-template-columns:1fr 1fr}
table{width:100%;border-collapse:collapse;font-size:.78rem}th{text-align:left;color:var(--dim);font-weight:600;padding:8px;border-bottom:1px solid var(--bd);position:sticky;top:0;background:var(--panel)}
td{padding:7px 8px;border-bottom:1px solid #ffffff08;vertical-align:top;word-break:break-word}.scroll{max-height:62vh;overflow-y:auto}
.tag{padding:2px 8px;border-radius:99px;font-size:.68rem;font-weight:700;background:#38bdf822;color:var(--acc)}
.High{background:#ef444433;color:#fca5a5}.Medium{background:#f59e0b33;color:#fcd34d}.Low{background:#10b98133;color:#6ee7b7}
.dim{color:var(--dim)}.mono{font-family:Consolas,monospace}
input,select{background:#0f172a;border:1px solid var(--bd);color:#fff;padding:8px 10px;border-radius:8px;font-size:.8rem}
.row{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px;align-items:center}.pulse{width:10px;height:10px;border-radius:50%;background:var(--red);display:inline-block;margin-right:6px}
.pulse.on{background:var(--green);box-shadow:0 0 10px var(--green);animation:b 1.4s infinite}@keyframes b{50%{opacity:.3}}
#toasts{position:fixed;right:20px;top:20px;display:flex;flex-direction:column;gap:8px;z-index:99}
.toast{background:#7f1d1d;border-left:4px solid var(--red);padding:10px 14px;border-radius:8px;font-size:.8rem;box-shadow:0 8px 24px #0009}
.sim{display:grid;grid-template-columns:repeat(auto-fill,minmax(150px,1fr));gap:8px;margin-bottom:14px}
@media(max-width:1100px){.kpis{grid-template-columns:repeat(3,1fr)}.g2,.g3,.g22{grid-template-columns:1fr}}
</style></head><body>
<nav>
 <div class="logo">🛡️ NETWORK IDS PRO</div>
 <button class="tab active" data-tab="overview">📊 Overview</button>
 <button class="tab" data-tab="traffic">📡 Live Traffic</button>
 <button class="tab" data-tab="alerts">🚨 Alerts</button>
 <button class="tab" data-tab="rules">📏 Detection Rules</button>
 <button class="tab" data-tab="blacklist">⛔ Blacklist</button>
 <button class="tab" data-tab="lab">🧪 Attack Lab &amp; Evaluation</button>
 <div class="cap">
  <h4>CAPTURE CONTROL</h4>
  <div id="startBox"><div id="ifaces"></div><button class="btn b-pri w100" onclick="startCap()">DEPLOY SHIELD</button></div>
<button id="liveOnlyBtn" class="btn b-ghost w100" style="margin-top:8px" onclick="enableLiveOnly()">STOP SIMULATED ATTACKS</button>
<div id="liveOnlyNote" class="dim" style="font-size:.68rem;margin-top:6px">Stops attack simulations; SYN Scan and TCP Port Scan remain available.</div>
  <div id="stopBox" style="display:none"><div style="text-align:center;margin-bottom:10px"><span class="pulse on"></span><b style="color:var(--green)">THREAT SCANNING</b></div>
   <button class="btn b-red w100" onclick="stopCap()">STOP CAPTURE</button></div>
 </div>
 <div class="user">Signed in as <b>__USER__</b> · <a href="/logout">Logout</a></div>
</nav>
<main>
<section id="overview" class="active">
 <h2>Security Overview</h2>
 <div class="grid kpis">
  <div class="kpi"><span>Shield</span><h3 id="kSt">OFFLINE</h3></div>
  <div class="kpi"><span>Packets</span><h3 id="kPk">0</h3></div>
  <div class="kpi"><span>Traffic</span><h3 id="kBy">0 B</h3></div>
  <div class="kpi"><span>Packets/sec</span><h3 id="kPps">0</h3></div>
  <div class="kpi"><span>Threats</span><h3 id="kAl" style="color:var(--red)">0</h3></div>
  <div class="kpi"><span>Uptime</span><h3 id="kUp">0s</h3></div>
 </div>
 <div class="grid g2" style="margin-bottom:14px">
  <div class="panel"><h3>TRAFFIC &amp; ALERTS (LAST 60s)</h3><div class="ch"><canvas id="cTimeline"></canvas></div></div>
  <div class="panel"><h3>PROTOCOL DISTRIBUTION</h3><div class="ch"><canvas id="cProto"></canvas></div></div>
 </div>
 <div class="grid g3" style="margin-bottom:14px">
  <div class="panel"><h3>ATTACKS DETECTED</h3><div class="ch"><canvas id="cAttack"></canvas></div></div>
  <div class="panel"><h3>SEVERITY</h3><div class="ch"><canvas id="cSev"></canvas></div></div>
  <div class="panel"><h3>TOP TALKERS (SOURCE IPs)</h3><div class="ch"><canvas id="cTalk"></canvas></div></div>
 </div>
 <div class="panel"><h3>LATEST ALERTS</h3><div class="scroll" style="max-height:260px"><table><thead><tr><th>Time</th><th>Severity</th><th>Type</th><th>Details</th></tr></thead><tbody id="recent"></tbody></table></div></div>
</section>

<section id="traffic"><h2>Live Traffic <span class="dim" style="font-size:.75rem">(rate-limited sample of packets)</span></h2>
 <div class="panel"><div class="scroll"><table><thead><tr><th>Time</th><th>Source</th><th>Destination</th><th>Proto</th><th>Size</th><th>Summary</th></tr></thead><tbody id="pktBody" class="mono"></tbody></table></div></div></section>

<section id="alerts"><h2>Alert History</h2>
 <div class="row"><select id="fSev" onchange="renderAlerts()"><option value="">All severities</option><option>High</option><option>Medium</option><option>Low</option></select>
  <input id="fTxt" placeholder="Search alerts..." oninput="renderAlerts()" style="min-width:240px">
  <a href="/api/alerts/export"><button class="btn b-ghost">⬇ Export CSV</button></a>
  <button class="btn b-red" onclick="clearAlerts()">Clear all</button></div>
 <div class="panel"><div class="scroll"><table><thead><tr><th>#</th><th>Time</th><th>Severity</th><th>Type</th><th>Source</th><th>Details</th></tr></thead><tbody id="alertBody"></tbody></table></div></div></section>

<section id="rules"><h2>Custom Detection Rules</h2>
 <div class="panel" style="margin-bottom:14px"><div class="row">
  <select id="rProto" onchange="document.getElementById('rFlags').style.display=this.value=='tcp'?'':'none'"><option value="tcp">TCP</option><option value="udp">UDP</option></select>
  <input id="rSrc" placeholder="Src IP (*)" size="12"><input id="rDst" placeholder="Dst IP (*)" size="12">
  <input id="rSp" placeholder="Src port (*)" size="9"><input id="rDp" placeholder="Dst port (*)" size="9">
  <input id="rFlags" placeholder="Flags e.g. S, SA (*)" size="14"><input id="rMsg" placeholder="Alert message" style="min-width:200px">
  <button class="btn b-pri" onclick="addRule()">ADD RULE</button></div>
  <div class="dim" style="font-size:.75rem">Leave a field empty to match anything (*).</div></div>
 <div class="panel"><table><thead><tr><th>Proto</th><th>Src IP</th><th>Dst IP</th><th>Sport</th><th>Dport</th><th>Flags</th><th>Message</th><th>Status</th><th></th></tr></thead><tbody id="ruleBody"></tbody></table></div></section>

<section id="blacklist"><h2>Malicious IP Blacklist</h2>
 <div class="panel" style="margin-bottom:14px"><div class="row"><input id="bIp" placeholder="IP address"><input id="bDesc" placeholder="Reason" style="min-width:240px"><button class="btn b-pri" onclick="addIp()">ADD</button></div></div>
 <div class="panel"><table><thead><tr><th>IP Address</th><th>Description</th><th></th></tr></thead><tbody id="ipBody"></tbody></table></div></section>

<section id="lab"><h2>Attack Lab &amp; Evaluation</h2>
 <div class="panel" style="margin-bottom:14px;border-color:var(--acc)">
  <h3>SIMULATION CONTROL</h3>
  <button id="liveOnlyLabBtn" class="btn b-ghost" onclick="enableLiveOnly()">STOP SIMULATED ATTACKS</button>
  <div id="liveOnlyLabNote" class="dim" style="font-size:.75rem;margin-top:8px">Stops attack simulations only. SYN Scan and TCP Port Scan remain available.</div>
 </div>
 <div class="panel" style="margin-bottom:14px"><h3>SIMULATE ATTACKS (synthetic packets, no admin rights needed)</h3>
  <div class="sim">
   <button class="btn b-ghost" onclick="sim('syn')">SYN Scan</button><button class="btn b-ghost" onclick="sim('portscan')">TCP Port Scan</button>
   <button class="btn b-ghost" onclick="sim('brute')">Brute Force</button><button class="btn b-ghost" onclick="sim('udp')">UDP Flood</button>
   <button class="btn b-ghost" onclick="sim('dos')">DoS</button><button class="btn b-ghost" onclick="sim('rst')">TCP RST Flood</button>
   <button class="btn b-ghost" onclick="sim('icmp')">Large ICMP</button><button class="btn b-ghost" onclick="sim('smurf')">Smurf</button>
   <button class="btn b-ghost" onclick="sim('frag')">IP Fragmentation</button><button class="btn b-ghost" onclick="sim('land')">Land Attack</button>
   <button class="btn b-ghost" onclick="sim('arp')">ARP Spoofing</button><button class="btn b-ghost" onclick="sim('dns')">DNS Tunneling</button>
   <button class="btn b-ghost" onclick="sim('mac')">MAC Flooding</button><button class="btn b-ghost" onclick="sim('mal')">Malicious IP</button>
   <button class="btn b-grn" onclick="sim('all')">▶ RUN ALL</button><button class="btn b-red" onclick="resetStats()">Reset stats</button></div></div>
 <div class="grid kpis" style="grid-template-columns:repeat(7,1fr)">
  <div class="kpi"><span>TP</span><h3 id="mTP">-</h3></div><div class="kpi"><span>FP</span><h3 id="mFP">-</h3></div><div class="kpi"><span>FN</span><h3 id="mFN">-</h3></div>
  <div class="kpi"><span>Precision</span><h3 id="mP">-</h3></div><div class="kpi"><span>Recall</span><h3 id="mR">-</h3></div>
  <div class="kpi"><span>F1</span><h3 id="mF">-</h3></div><div class="kpi"><span>Event Acc</span><h3 id="mA">-</h3></div></div>
 <div class="panel"><h3>ACTUAL (SIMULATED) VS DETECTED</h3><div class="ch" style="height:320px"><canvas id="cEval"></canvas></div></div></section>
</main>
<div id="toasts"></div>

<script>
const $=s=>document.querySelector(s);
const esc=s=>String(s==null?'':s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
async function api(u,m='GET',b){const r=await fetch(u,{method:m,headers:{'Content-Type':'application/json'},body:b?JSON.stringify(b):undefined});
  if(r.status===401){location='/';return null}try{return await r.json()}catch(e){return null}}
function toast(t){const d=document.createElement('div');d.className='toast';d.textContent=t;$('#toasts').appendChild(d);setTimeout(()=>d.remove(),4500)}
const hb=n=>{const u=['B','KB','MB','GB','TB'];let i=0;while(n>=1024&&i<4){n/=1024;i++}return n.toFixed(i?1:0)+' '+u[i]};
const hs=n=>n<60?n+'s':n<3600?Math.floor(n/60)+'m '+n%60+'s':Math.floor(n/3600)+'h '+Math.floor(n%3600/60)+'m';

document.querySelectorAll('.tab').forEach(b=>b.onclick=()=>{document.querySelectorAll('.tab,section').forEach(e=>e.classList.remove('active'));
  b.classList.add('active');$('#'+b.dataset.tab).classList.add('active');Object.values(charts).forEach(c=>c.resize())});

/* ---------- charts ---------- */
const C=['#38bdf8','#ef4444','#10b981','#f59e0b','#a78bfa','#f472b6','#2dd4bf','#64748b','#fb923c','#84cc16'];
Chart.defaults.color='#94a3b8';Chart.defaults.borderColor='#273449';
const charts={};
const base={responsive:true,maintainAspectRatio:false,animation:false};
function mk(id,cfg){charts[id]=new Chart(document.getElementById(id),cfg)}
mk('cTimeline',{type:'line',data:{labels:[],datasets:[{label:'Packets/s',data:[],borderColor:C[0],backgroundColor:'#38bdf825',fill:true,tension:.3,pointRadius:0,yAxisID:'y'},
 {label:'Alerts/s',type:'bar',data:[],backgroundColor:C[1],yAxisID:'y1'}]},options:{...base,scales:{y:{beginAtZero:true},y1:{beginAtZero:true,position:'right',grid:{drawOnChartArea:false},ticks:{precision:0}},x:{ticks:{maxTicksLimit:8}}}}});
mk('cProto',{type:'doughnut',data:{labels:[],datasets:[{data:[],backgroundColor:C,borderWidth:0}]},options:{...base,plugins:{legend:{position:'right'}}}});
mk('cAttack',{type:'bar',data:{labels:[],datasets:[{data:[],backgroundColor:C}]},options:{...base,plugins:{legend:{display:false}},scales:{y:{beginAtZero:true,ticks:{precision:0}},x:{ticks:{maxRotation:40}}}}});
mk('cSev',{type:'doughnut',data:{labels:[],datasets:[{data:[],backgroundColor:[],borderWidth:0}]},options:{...base,plugins:{legend:{position:'right'}}}});
mk('cTalk',{type:'bar',data:{labels:[],datasets:[{data:[],backgroundColor:C[0]}]},options:{...base,indexAxis:'y',plugins:{legend:{display:false}}}});
mk('cEval',{type:'bar',data:{labels:[],datasets:[{label:'Actual (simulated)',data:[],backgroundColor:C[7]},{label:'Detected',data:[],backgroundColor:C[0]}]},options:{...base,scales:{y:{beginAtZero:true,ticks:{precision:0}}}}});
function setC(id,labels,...ds){const c=charts[id];c.data.labels=labels;ds.forEach((d,i)=>c.data.datasets[i].data=d);c.update('none')}

/* ---------- stats ---------- */
async function refreshStats(){
 const s=await api('/api/stats');if(!s)return;
 $('#kSt').textContent=s.capturing?'ACTIVE':'OFFLINE';$('#kSt').style.color=s.capturing?'var(--green)':'var(--red)';
 $('#kPk').textContent=s.total_packets.toLocaleString();$('#kBy').textContent=hb(s.total_bytes);
 $('#kPps').textContent=s.pps;$('#kAl').textContent=s.total_alerts.toLocaleString();$('#kUp').textContent=hs(s.uptime);
 $('#startBox').style.display=s.capturing?'none':'';$('#stopBox').style.display=s.capturing?'':'none';
  const stopped=!!s.attacks_stopped;const modeText=stopped?'SIMULATED ATTACKS STOPPED':'STOP SIMULATED ATTACKS';['liveOnlyBtn','liveOnlyLabBtn'].forEach(id=>{const b=$('#'+id);if(b){b.textContent=modeText;b.disabled=stopped;b.style.opacity=stopped?'.65':'1';}});const noteText=stopped?'Attack simulations are blocked. SYN Scan and TCP Port Scan still work.':'Stops attack simulations only; scan buttons remain available.';['liveOnlyNote','liveOnlyLabNote'].forEach(id=>{const n=$('#'+id);if(n)n.textContent=noteText;});
 setC('cTimeline',s.timeline.labels,s.timeline.packets,s.timeline.alerts);
 setC('cProto',Object.keys(s.protocols),Object.values(s.protocols));
 setC('cAttack',Object.keys(s.attack_counts),Object.values(s.attack_counts));
 const sv=Object.keys(s.severity),sc={High:'#ef4444',Medium:'#f59e0b',Low:'#10b981'};
 charts.cSev.data.datasets[0].backgroundColor=sv.map(k=>sc[k]||'#64748b');setC('cSev',sv,Object.values(s.severity));
 setC('cTalk',s.top_talkers.map(x=>x[0]),s.top_talkers.map(x=>x[1]));
 const keys=[...new Set([...Object.keys(s.ground_truth),...Object.keys(s.attack_counts)])];
 setC('cEval',keys,keys.map(k=>s.ground_truth[k]||0),keys.map(k=>s.attack_counts[k]||0));
 const m=s.metrics;
 [['mTP','TP'],['mFP','FP'],['mFN','FN'],['mP','precision'],['mR','recall'],['mF','f1'],['mA','accuracy']].forEach(([id,k])=>$('#'+id).textContent=m?m[k]:'-');
}

/* ---------- alerts ---------- */
let ALERTS=[],lastId=0,first=true;
async function refreshAlerts(){
 const a=await api('/api/alerts?limit=500');if(!a)return;
 const top=a.length?a[0].id:0;
 if(!first)a.filter(x=>x.id>lastId&&x.severity==='High').slice(0,3).forEach(x=>toast('🚨 '+x.attack_type+' — '+(x.src_ip||'')));
 lastId=Math.max(lastId,top);first=false;ALERTS=a;renderAlerts();
 $('#recent').innerHTML=a.slice(0,8).map(x=>`<tr><td>${esc(x.timestamp)}</td><td><span class="tag ${esc(x.severity)}">${esc(x.severity)}</span></td><td>${esc(x.attack_type)}</td><td class="dim">${esc(x.message)}</td></tr>`).join('')||'<tr><td colspan=4 class="dim">No alerts yet</td></tr>';
}
function renderAlerts(){
 const sv=$('#fSev').value,t=$('#fTxt').value.toLowerCase();
 $('#alertBody').innerHTML=ALERTS.filter(x=>(!sv||x.severity===sv)&&(!t||(x.message+x.attack_type+(x.src_ip||'')).toLowerCase().includes(t)))
  .map(x=>`<tr><td>${x.id}</td><td>${esc(x.timestamp)}</td><td><span class="tag ${esc(x.severity)}">${esc(x.severity)}</span></td><td>${esc(x.attack_type)}</td><td class="mono">${esc(x.src_ip||'-')}</td><td class="dim">${esc(x.message)}</td></tr>`).join('');
}
async function clearAlerts(){if(confirm('Delete all alerts?')){await api('/api/alerts/clear','POST');lastId=0;refreshAlerts()}}

/* ---------- packets ---------- */
let pLast=0;
async function refreshPackets(){
 const p=await api('/api/packets?since='+pLast);if(!p||!p.length)return;pLast=p[p.length-1].id;const tb=$('#pktBody');
 p.forEach(x=>{const tr=document.createElement('tr');tr.innerHTML=`<td>${esc(x.time)}</td><td>${esc(x.src)}</td><td>${esc(x.dst)}</td><td><span class="tag">${esc(x.proto)}</span></td><td>${x.size}</td><td class="dim">${esc(x.summary)}</td>`;tb.prepend(tr)});
 while(tb.children.length>150)tb.lastChild.remove();
}

/* ---------- capture ---------- */
async function loadIfaces(){const l=await api('/api/interfaces');if(!l)return;
 $('#ifaces').innerHTML=l.map(i=>`<label class="iface"><input type="checkbox" value="${esc(i.name)}"><span>${esc(i.label)}</span></label>`).join('')}
async function startCap(){const ifs=[...document.querySelectorAll('#ifaces input:checked')].map(i=>i.value);
 if(!ifs.length)return toast('Select at least one interface');const r=await api('/api/capture/start','POST',{interfaces:ifs});toast(r?r.message:'Error');refreshStats()}
async function stopCap(){const r=await api('/api/capture/stop','POST');toast(r.message);refreshStats()}
async function enableLiveOnly(){if(!confirm('Stop simulated attack scenarios? SYN Scan and TCP Port Scan will remain available.'))return;const r=await api('/api/mode/live-only','POST');toast(r?r.message:'Could not stop simulated attacks');refreshStats()}

/* ---------- rules ---------- */
async function loadRules(){const r=await api('/api/rules');if(!r)return;
 $('#ruleBody').innerHTML=r.map(x=>`<tr><td><span class="tag">${esc(x.protocol.toUpperCase())}</span></td><td>${esc(x.src_ip)}</td><td>${esc(x.dst_ip)}</td><td>${esc(x.src_port)}</td><td>${esc(x.dst_port)}</td><td>${esc(x.tcp_flags)}</td><td>${esc(x.message)}</td>
 <td><button class="btn ${x.enabled?'b-grn':'b-ghost'}" onclick="toggleRule(${x.id})">${x.enabled?'ON':'OFF'}</button></td><td><button class="btn b-red" onclick="delRule(${x.id})">✕</button></td></tr>`).join('')||'<tr><td colspan=9 class="dim">No rules</td></tr>'}
async function addRule(){const r=await api('/api/rules','POST',{protocol:$('#rProto').value,src_ip:$('#rSrc').value,dst_ip:$('#rDst').value,src_port:$('#rSp').value,dst_port:$('#rDp').value,tcp_flags:$('#rFlags').value,message:$('#rMsg').value});
 if(r&&r.ok){['rSrc','rDst','rSp','rDp','rFlags','rMsg'].forEach(i=>$('#'+i).value='');loadRules()}else toast(r?r.message:'Error')}
async function toggleRule(i){await api('/api/rules/'+i+'/toggle','POST');loadRules()}
async function delRule(i){await api('/api/rules/'+i,'DELETE');loadRules()}

/* ---------- blacklist ---------- */
async function loadIps(){const r=await api('/api/ips');if(!r)return;
 $('#ipBody').innerHTML=r.map(x=>`<tr><td class="mono">${esc(x.ip_address)}</td><td>${esc(x.description)}</td><td><button class="btn b-red" onclick="delIp(${x.id})">✕</button></td></tr>`).join('')||'<tr><td colspan=3 class="dim">Blacklist is empty</td></tr>'}
async function addIp(){const r=await api('/api/ips','POST',{ip:$('#bIp').value,desc:$('#bDesc').value});if(r&&r.ok){$('#bIp').value=$('#bDesc').value='';loadIps()}else toast(r?r.message:'Error')}
async function delIp(i){await api('/api/ips/'+i,'DELETE');loadIps()}

/* ---------- lab ---------- */
async function sim(n){const r=await api('/api/simulate','POST',{scenario:n});toast(r&&r.ok?'Simulation started: '+n:(r&&r.message)||'Simulation could not be started')}
async function resetStats(){await api('/api/stats/reset','POST');pLast=0;$('#pktBody').innerHTML='';refreshStats()}

loadIfaces();loadRules();loadIps();refreshStats();refreshAlerts();
setInterval(refreshStats,2000);setInterval(refreshAlerts,2500);setInterval(refreshPackets,1000);
document.querySelectorAll('.tab').forEach(b=>b.addEventListener('click',()=>{if(b.dataset.tab=='rules')loadRules();if(b.dataset.tab=='blacklist')loadIps()}));
</script></body></html>"""

# ----------------------------------------------------------------- MAIN
if __name__ == "__main__":
    init_db()
    reload_ips()
    reload_rules()
    print("\n[*] Network IDS Pro running at http://127.0.0.1:5000  (login: admin / admin123)\n")
    if not os.environ.get("WERKZEUG_RUN_MAIN"):
        threading.Timer(1.5, lambda: webbrowser.open("http://127.0.0.1:5000/")).start()
    app.run(host="127.0.0.1", port=5000, debug=False, threaded=True)