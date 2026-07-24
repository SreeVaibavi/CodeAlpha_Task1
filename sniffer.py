# Simple Network Packet Sniffer using Scapy
# Run as Administrator/root

from scapy.all import sniff, IP, TCP, UDP

print("Starting packet capture...\n")

def process_packet(packet):

    # Check if packet contains IP layer
    if packet.haslayer(IP):

        src_ip = packet[IP].src
        dst_ip = packet[IP].dst

        protocol = "Other"

        if packet.haslayer(TCP):
            protocol = "TCP"

        elif packet.haslayer(UDP):
            protocol = "UDP"

        print(f"Protocol: {protocol}")
        print(f"Source IP: {src_ip}")
        print(f"Destination IP: {dst_ip}")
        print("-" * 50)

# Capture packets continuously
sniff(prn=process_packet, store=False)
