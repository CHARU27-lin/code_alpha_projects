import os
import csv

# Fix Scapy cache permission issue
os.environ["SCAPY_CACHE_FOLDER"] = "C:\\Temp\\scapy_cache"

from scapy.all import sniff
from scapy.layers.inet import IP, TCP, UDP, ICMP
from colorama import Fore, Style, init
from collections import defaultdict
from datetime import datetime

# ========================================
# INITIALIZE COLORAMA
# ========================================

init(autoreset=True)

# ========================================
# GLOBAL VARIABLES
# ========================================

packet_count = 0
tcp_count = 0
udp_count = 0
icmp_count = 0
other_count = 0

# Track possible port scans
scan_tracker = defaultdict(set)

# ========================================
# COMMON PORTS
# ========================================

common_ports = {

    20: "FTP Data",
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    67: "DHCP",
    68: "DHCP",
    69: "TFTP",
    80: "HTTP",
    110: "POP3",
    123: "NTP",
    137: "NetBIOS",
    138: "NetBIOS Datagram",
    139: "NetBIOS Session",
    143: "IMAP",
    161: "SNMP",
    389: "LDAP",
    443: "HTTPS",
    445: "SMB",
    587: "SMTP TLS",
    993: "IMAPS",
    995: "POP3S",
    3306: "MySQL",
    3389: "RDP"
}

# ========================================
# CREATE CSV FILE
# ========================================

with open("packet_logs.csv", "w", newline="") as file:

    writer = csv.writer(file)

    writer.writerow([
        "Time",
        "Source IP",
        "Destination IP",
        "Protocol",
        "Source Port",
        "Destination Port",
        "Service",
        "Payload Size"
    ])

# ========================================
# PROCESS PACKET FUNCTION
# ========================================

def process_packet(packet):

    global packet_count
    global tcp_count
    global udp_count
    global icmp_count
    global other_count

    # Ignore non-IP packets
    if not packet.haslayer(IP):
        return

    ip_layer = packet[IP]

    src_ip = ip_layer.src
    dst_ip = ip_layer.dst

    # Ignore multicast traffic
    if dst_ip.startswith("224.") or dst_ip.startswith("239."):
        return

    packet_count += 1

    protocol = "OTHER"
    src_port = "-"
    dst_port = "-"
    service = "Unknown"

    # ========================================
    # TCP PACKETS
    # ========================================

    if packet.haslayer(TCP):

        protocol = "TCP"
        tcp_count += 1

        tcp_layer = packet[TCP]

        src_port = tcp_layer.sport
        dst_port = tcp_layer.dport

        # Service Detection
        if dst_port in common_ports:
            service = common_ports[dst_port]

        elif src_port in common_ports:
            service = common_ports[src_port]

        else:
            service = "Unknown"

        # Port Scan Detection
        scan_tracker[src_ip].add(dst_port)

        if len(scan_tracker[src_ip]) > 15:

            print(Fore.RED + Style.BRIGHT)
            print("⚠ POSSIBLE PORT SCAN DETECTED!")
            print(f"Suspicious IP: {src_ip}")

    # ========================================
    # UDP PACKETS
    # ========================================

    elif packet.haslayer(UDP):

        protocol = "UDP"
        udp_count += 1

        udp_layer = packet[UDP]

        src_port = udp_layer.sport
        dst_port = udp_layer.dport

        # Service Detection
        if dst_port in common_ports:
            service = common_ports[dst_port]

        elif src_port in common_ports:
            service = common_ports[src_port]

        else:
            service = "Unknown"

    # ========================================
    # ICMP PACKETS
    # ========================================

    elif packet.haslayer(ICMP):

        protocol = "ICMP"
        icmp_count += 1

    # ========================================
    # OTHER PACKETS
    # ========================================

    else:

        other_count += 1

    # ========================================
    # PAYLOAD SIZE
    # ========================================

    payload_size = len(bytes(packet.payload))

    # ========================================
    # SAVE TO CSV
    # ========================================

    with open("packet_logs.csv", "a", newline="") as file:

        writer = csv.writer(file)

        writer.writerow([
            datetime.now(),
            src_ip,
            dst_ip,
            protocol,
            src_port,
            dst_port,
            service,
            payload_size
        ])

    # ========================================
    # DISPLAY OUTPUT
    # ========================================

    print(Fore.CYAN + "\n========================================")

    print(Fore.YELLOW + f"Packet Number : {packet_count}")

    print(Fore.GREEN + f"Time          : {datetime.now()}")

    print(Fore.WHITE + f"Source IP     : {src_ip}")

    print(Fore.WHITE + f"Destination IP: {dst_ip}")

    print(Fore.MAGENTA + f"Protocol      : {protocol}")

    print(Fore.BLUE + f"Source Port   : {src_port}")

    print(Fore.BLUE + f"Dest Port     : {dst_port}")

    print(Fore.GREEN + f"Service       : {service}")

    print(Fore.LIGHTBLACK_EX + f"Payload Size  : {payload_size} bytes")

    # ========================================
    # LIVE TRAFFIC STATISTICS
    # ========================================

    if packet_count % 10 == 0:

        print(Fore.GREEN + "\n========== TRAFFIC STATISTICS ==========")

        print(Fore.RED + f"TCP Packets   : {tcp_count}")

        print(Fore.BLUE + f"UDP Packets   : {udp_count}")

        print(Fore.MAGENTA + f"ICMP Packets  : {icmp_count}")

        print(Fore.YELLOW + f"Other Packets : {other_count}")

        print(Fore.CYAN + f"Total Packets : {packet_count}")

        print(Fore.GREEN + "========================================")

# ========================================
# START PROGRAM
# ========================================

print(Fore.GREEN + Style.BRIGHT)

print("""
========================================
 Advanced Network Sniffer + Mini IDS
 CodeAlpha Cyber Security Internship
========================================
""")

print(Fore.YELLOW + "Starting Packet Capture...\n")

# ========================================
# START SNIFFING
# ========================================

try:

    sniff(filter="ip", prn=process_packet, store=False)

except KeyboardInterrupt:

    print(Fore.RED + "\nStopping Sniffer...")

    print(Fore.CYAN + "\n========== FINAL REPORT ==========")

    print(f"Total Packets : {packet_count}")
    print(f"TCP Packets   : {tcp_count}")
    print(f"UDP Packets   : {udp_count}")
    print(f"ICMP Packets  : {icmp_count}")
    print(f"Other Packets : {other_count}")

    print(Fore.GREEN + "\nProgram exited successfully.")
