from scapy.all import sniff, IP, TCP, UDP

def process_packet(packet):
    if IP in packet:
        ip_layer = packet[IP]
        print(f"\n[+] IP Packet: {ip_layer.src} -> {ip_layer.dst}")
        print(f"    Protocol: {ip_layer.proto}")
        if TCP in packet:
            print("    TCP Segment:")
            print(f"    Source Port: {packet[TCP].sport}, Dest Port: {packet[TCP].dport}")
        elif UDP in packet:
            print("    UDP Segment:")
            print(f"    Source Port: {packet[UDP].sport}, Dest Port: {packet[UDP].dport}")
        print(f"    Payload: {bytes(packet[IP].payload)}")

print("Starting packet capture (Press Ctrl+C to stop)...")
sniff(prn=process_packet, store=False)
