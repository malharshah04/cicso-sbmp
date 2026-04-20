import pyshark
import csv
import json
import matplotlib.pyplot as plt
from collections import Counter
from packaging.version import parse as LooseVersion

def export_to_csv(pcap_file, output_file):
    with pyshark.FileCapture(pcap_file) as capture:
        with open(output_file, 'w', newline='') as csvfile:
            fieldnames = ['timestamp', 'source', 'destination', 'protocol', 'length']
            writer = csv.DictWriter(csvfile, fieldnames=fieldnames)

            writer.writeheader()
            for packet in capture:
                try:
                    writer.writerow({
                        'timestamp': packet.sniff_time,
                        'source': packet.ip.src if hasattr(packet, 'ip') else 'N/A',
                        'destination': packet.ip.dst if hasattr(packet, 'ip') else 'N/A',
                        'protocol': packet.transport_layer if hasattr(packet, 'transport_layer') else 'N/A',
                        'length': int(packet.length) if packet.length.isdigit() else 'N/A'
                    })
                except AttributeError:
                    # Skips packets that do not have the required layers
                    pass

def export_to_json(pcap_file, output_file):
    with pyshark.FileCapture(pcap_file) as capture:
        packets = []
        for packet in capture:
            try:
                packets.append({
                    'timestamp': str(packet.sniff_time),
                    'source': packet.ip.src if hasattr(packet, 'ip') else 'N/A',
                    'destination': packet.ip.dst if hasattr(packet, 'ip') else 'N/A',
                    'protocol': packet.transport_layer if hasattr(packet, 'transport_layer') else 'N/A',
                    'length': int(packet.length) if packet.length.isdigit() else 'N/A'
                })
            except AttributeError:
                # Skips packets that do not have the required layers
                pass

        with open(output_file, 'w') as jsonfile:
            json.dump(packets, jsonfile, indent=4)

def plot_protocol_distribution(pcap_file):
    with pyshark.FileCapture(pcap_file) as capture:
        protocol_counter = Counter()

        for packet in capture:
            protocol = packet.transport_layer if hasattr(packet, 'transport_layer') else 'N/A'
            if protocol != 'N/A':  # Only count valid protocols
                protocol_counter[protocol] += 1

        # Plotting the protocol distribution
        protocols = list(protocol_counter.keys())
        counts = list(protocol_counter.values())

        plt.figure(figsize=(10, 6))
        plt.bar(protocols, counts, color='skyblue')
        plt.title('Protocol Distribution in Captured Packets')
        plt.xlabel('Protocol')
        plt.ylabel('Number of Packets')
        plt.xticks(rotation=45)  # Rotate x labels for better readability
        plt.show()

def compare_versions(version1, version2):
    v1 = LooseVersion(version1)
    v2 = LooseVersion(version2)

    if v1 < v2:
        print(f"{version1} is less than {version2}")
    elif v1 > v2:
        print(f"{version1} is greater than {version2}")
    else:
        print(f"{version1} is equal to {version2}")

# Example usage:
export_to_csv('capture.pcap', 'packets.csv')
export_to_json('capture.pcap', 'packets.json')
plot_protocol_distribution('capture.pcap')

# Version comparison example
compare_versions('1.0.0', '2.0.0')