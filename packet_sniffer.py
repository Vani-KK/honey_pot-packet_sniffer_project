from scapy.all import sniff, IP, TCP
import time

ip_tracker = {}

def log_suspicious(ip):
    with open("sniffer_logs.txt", "a") as f:
        f.write(f"[Sniffer Alert] Suspicious IP: {ip} at {time.ctime()}\n")

def packet_callback(pkt):
    if pkt.haslayer(IP) and pkt.haslayer(TCP):
        ip = pkt[IP].src
        dport = pkt[TCP].dport

        if dport == 5000:  # Your Flask port
            if ip not in ip_tracker:
                ip_tracker[ip] = [time.time()]
            else:
                ip_tracker[ip].append(time.time())
                # More than 5 hits in 15 sec
                recent = [t for t in ip_tracker[ip] if time.time() - t < 15]
                ip_tracker[ip] = recent
                if len(recent) > 5:
                    log_suspicious(ip)
                    ip_tracker[ip] = []  # Reset

def start_sniffer():
    sniff(prn=packet_callback, store=0)
