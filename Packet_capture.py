import pyshark

def capture_packets(interface, output_file, packet_count):
    try:
        # Start capturing packets on the specified interface
        capture = pyshark.LiveCapture(interface=interface, custom_parameters=['-V'])

        # Open the output file to save captured packets
        with open(output_file, 'w') as file:
            for i, packet in enumerate(capture.sniff_continuously(packet_count=packet_count)):
                file.write(str(packet) + '\n')
                print(f'Captured Packet {i+1}: {packet}')
    except Exception as e:
        print(f"An error occurred: {e}")

if __name__ == '__main__':
    interface = 'Ethernet 2'  # Change this to your network interface
    output_file = 'captured_packets.txt'
    packet_count = 10  # Number of packets to capture

    capture_packets(interface, output_file, packet_count)
