from scapy.all import sniff, Ether, IP, TCP, UDP, ICMP, DNS, Raw, get_if_list, conf, get_working_if
import datetime
import sys
import time

packet_count = 0

def analyze_packet(packet):
    global packet_count
    packet_count += 1
    
    now = datetime.datetime.now().strftime("%H:%M:%S")
    print(f"\n[{now}] Packet #{packet_count}")

    if Ether in packet:
        eth = packet[Ether]
        print(f"   Ethernet   Src MAC: {eth.src}  →  Dst MAC: {eth.dst}")

    if IP in packet:
        ip = packet[IP]
        print(f"   IP         {ip.src:16}  →  {ip.dst:16}  (TTL: {ip.ttl})")

        if TCP in packet:
            tcp = packet[TCP]
            print(f"   TCP        Port {tcp.sport:5} → Port {tcp.dport:5}   Flags: {tcp.flags}")

        elif UDP in packet:
            udp = packet[UDP]
            print(f"   UDP        Port {udp.sport:5} → Port {udp.dport:5}")

        elif ICMP in packet:
            print(f"   ICMP       Ping / Reply")

        if DNS in packet:
            dns = packet[DNS]
            name = dns.qd.qname.decode(errors="ignore") if dns.qd else "Unknown"
            print(f"   DNS        Querying: {name}")

        if Raw in packet and len(packet[Raw].load) > 0:
            payload = packet[Raw].load
            print(f"   Payload    {len(payload)} bytes")

            try:
                text = payload.decode("utf-8", errors="ignore")
                if text.strip():
                    clean_text = text[:100].replace("\n", " ").replace("\r", " ")
                    print(f"             → {clean_text}")
            except:
                print(f"             → (binary) First 20 bytes: {payload[:20].hex()}")

    print("-" * 75)


# ────────────────────────────────────────────────
print("NETWORK SNIFFER - Improved Version")
print("───────────────────────────────────────────────")

# Try to detect a good default interface
default_iface = None
try:
    default_iface = conf.iface
    print(f"Scapy thinks default interface is: {default_iface}")
except:
    print("Could not auto-detect default interface.")

# Show all available interfaces
print("\nAvailable interfaces:")
interfaces = get_if_list()
for i, iface in enumerate(interfaces, 1):
    print(f"  {i}. {iface}")

print("\nOptions:")
print("  • Press Enter             → use default / auto-detected")
print("  • Type number (1,2,3...)  → choose from list")
print("  • Type full name          → paste exact name (e.g. \\Device\\NPF_{...})")

choice = input("\nYour choice: ").strip()

selected_iface = None

if choice == "":
    selected_iface = default_iface or get_working_if()
    if selected_iface:
        print(f"→ Using auto-detected/default: {selected_iface}")
    else:
        print("No default interface found → please choose a number or name")
        sys.exit(1)

elif choice.isdigit():
    idx = int(choice) - 1
    if 0 <= idx < len(interfaces):
        selected_iface = interfaces[idx]
        print(f"→ Selected: {selected_iface}")
    else:
        print("Invalid number!")
        sys.exit(1)

else:
    selected_iface = choice
    print(f"→ Using entered name: {selected_iface}")

print(f"\nStarting sniffer on → {selected_iface}")
print("  • Will stop after 60 seconds OR 50 packets (whichever first)")
print("  • Press Ctrl+C anytime to stop earlier")
print("  • Tip: In another terminal run:   ping 8.8.8.8 -t   (Windows)")
print("                                 or:   ping 8.8.8.8   (repeat)")
print("───────────────────────────────────────────────\n")

try:
    sniff(
        iface=selected_iface,
        prn=analyze_packet,
        store=False,
        timeout=60,           # auto-stop after 60 seconds of inactivity
        count=50,             # or after capturing 50 packets
        filter=""             # remove or change e.g. "tcp port 80 or icmp"
    )

    print("\n───────────────────────────────────────────────")
    print(f"Finished → captured {packet_count} packets")
    print("Run again or press Ctrl+C if still running")

except KeyboardInterrupt:
    print("\nStopped by user")
    print(f"Total packets: {packet_count}")

except PermissionError:
    print("\nPERMISSION ERROR")
    print("→ Run VS Code as Administrator (right-click → Run as administrator)")
    print("→ Make sure Npcap is installed: https://npcap.com")

except Exception as e:
    print(f"\nError: {e}")
    print("Common fixes:")
    print("  • Npcap installed?")
    print("  • VS Code / terminal run as Administrator?")
    print("  • Correct interface name? (try different one)")