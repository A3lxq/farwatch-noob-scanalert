"""
Deterministic scenario generator for farwatch-noob-scanalert.

Builds a synthetic firewall deny/allow log: background benign traffic,
one legit "heavy but single-service" host (decoy for Q2/Q9), and one
real port-scanning attacker. Fixed seed -> identical log content and
identical ground-truth answers on every boot, for every team (only the
flag VALUES differ per team, via CTF_SECRET -- the scenario itself does
not).
"""
import random

SEED = 20261218
random.seed(SEED)

BENIGN_IPS = [
    "198.51.100.{}".format(i) for i in range(10, 40)
]
HEAVY_BENIGN_IP = "198.51.100.77"   # health-check poller -- Q2/Q3 decoy, Q9 answer
ATTACKER_IP = "203.0.113.44"        # Q4/Q5/Q6/Q7/Q8/Q10 answer
COMMON_PORTS = [22, 25, 53, 80, 110, 143, 443, 993]
OPEN_PORT_FOR_ATTACKER = 8080        # the one port that answered -- Q8/Q10

START_TS = "2026-11-02T14:00:00Z"


def _ts(offset_seconds: int) -> str:
    # simple fixed-epoch offset formatter, no real datetime math needed
    # for a synthetic one-hour window starting at START_TS (14:00:00Z)
    h = 14 + offset_seconds // 3600
    m = (offset_seconds % 3600) // 60
    s = offset_seconds % 60
    return f"2026-11-02T{h:02d}:{m:02d}:{s:02d}Z"


def build_log():
    """Returns (log_text, answers_dict) -- single source of truth."""
    lines = []

    # background benign traffic: each benign IP makes 1-3 connections to
    # common ports, spread across the hour, almost all ALLOW
    t = 0
    for ip in BENIGN_IPS:
        for _ in range(random.randint(1, 3)):
            t += random.randint(5, 40)
            port = random.choice(COMMON_PORTS)
            lines.append((t, f"{_ts(t)} src={ip} dst=10.0.5.10 dport={port} proto=tcp action=ALLOW"))

    # heavy benign IP: many connections, but always to the SAME single
    # port (443) -- a legit monitoring/health-check poller, not a scanner
    t2 = 0
    heavy_count = 55
    for _ in range(heavy_count):
        t2 += random.randint(3, 8)
        lines.append((t2, f"{_ts(t2)} src={HEAVY_BENIGN_IP} dst=10.0.5.10 dport=443 proto=tcp action=ALLOW"))

    # the attacker: a tight port scan across many distinct ports in a
    # short window, all DENY except exactly one (the open port)
    scan_ports = sorted(random.sample(range(1024, 65000), 46)) + [OPEN_PORT_FOR_ATTACKER]
    random.shuffle(scan_ports)
    scan_start = 1800  # 14:30:00Z
    scan_lines = []
    tt = scan_start
    for i, port in enumerate(scan_ports):
        tt += random.randint(1, 3)
        action = "ALLOW" if port == OPEN_PORT_FOR_ATTACKER else "DENY"
        scan_lines.append((tt, f"{_ts(tt)} src={ATTACKER_IP} dst=10.0.5.10 dport={port} proto=tcp action={action}"))
    scan_first_ts = _ts(scan_lines[0][0])
    scan_last_ts = scan_lines[-1][0]
    scan_last_ts_str = _ts(scan_last_ts)

    all_lines = lines + scan_lines
    all_lines.sort(key=lambda x: x[0])
    log_text = "\n".join(l for _, l in all_lines) + "\n"

    total_lines = len(all_lines)

    # most-frequent overall source IP: the heavy benign poller (55 hits)
    # beats any individual background IP (1-3 hits each) and the
    # attacker (47 hits) -- confirm heavy_count > len(scan_ports)
    assert heavy_count > len(scan_ports), "decoy must out-count the attacker to be a believable red herring"
    most_frequent_ip = HEAVY_BENIGN_IP

    answers = {
        1: str(total_lines),
        2: most_frequent_ip,
        3: "1",  # heavy benign IP touches exactly 1 distinct port (443)
        4: ATTACKER_IP,
        5: str(len(scan_ports)),
        6: scan_first_ts,
        7: scan_last_ts_str,
        8: str(OPEN_PORT_FOR_ATTACKER),
        9: HEAVY_BENIGN_IP,
        10: f"{ATTACKER_IP}:{OPEN_PORT_FOR_ATTACKER}",
    }
    return log_text, answers


LOG_TEXT, ANSWERS = build_log()

QUESTIONS = {
    1: "How many total log lines are in firewall.log?",
    2: "Which single source IP has the most log entries overall?",
    3: "How many DISTINCT destination ports did that IP (from Q2) touch?",
    4: "Which single source IP contacted the largest number of DISTINCT destination ports?",
    5: "How many distinct destination ports did that IP (from Q4) touch?",
    6: "What is the UTC timestamp (ISO 8601, e.g. 2026-11-02T14:30:01Z) of that IP's FIRST log entry?",
    7: "What is the UTC timestamp of that IP's LAST log entry?",
    8: "Across all of that IP's attempts, exactly one connection was ALLOWed. What destination port was it?",
    9: "A second IP also has a very high connection count, but to only ONE destination port the whole time -- "
       "that's not a scanner, just a heavy legitimate client. Submit ITS IP address to confirm it's benign.",
    10: "Submit the attacker's identification string as '<ip>:<port>' (the scanning IP from Q4 and the one open port from Q8).",
}
