from scapy.all import sniff

protocols = {
    1 : "ICMP",
    6 : "TCP",
    17 : "UDP"
}

def process_packet(packet):
    print( "=" * 30)
    print("Packet Information")
    print( "=" * 30)
    proto = None
    if packet.haslayer("IP"):
        print(f"Source IP      : {packet['IP'].src}")
        print(f"Destination IP : {packet['IP'].dst}")

        proto = packet["IP"].proto

    print(f"Protocol       : {protocols.get(proto, 'Unknown')}")

    if packet.haslayer("Raw"):
        print("Payload: ", packet["Raw"].load)
    print( "=" * 30)
    
sniff(prn=process_packet)