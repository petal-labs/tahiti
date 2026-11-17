"""Node-local services for the network baseline fixture.

Answers UDP on port 53 (any datagram is echoed, which the probe counts as a
DNS reply) and accepts TCP on port 8053 on both families, plus TCP port 80
on the emulated metadata address. Runs until killed.
"""

import socket
import sys
import threading


def udp_echo(family, address):
    sock = socket.socket(family, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((address, 53))
    while True:
        data, peer = sock.recvfrom(512)
        sock.sendto(data, peer)


def tcp_accept(family, address, port):
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if family == socket.AF_INET6:
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    sock.bind((address, port))
    sock.listen(16)
    while True:
        connection, _peer = sock.accept()
        connection.close()


def main():
    host_v4, host_v6, metadata = sys.argv[1:4]
    services = [
        (udp_echo, (socket.AF_INET, host_v4)),
        (udp_echo, (socket.AF_INET6, host_v6)),
        (tcp_accept, (socket.AF_INET, host_v4, 8053)),
        # The wildcard IPv6 listener also covers the host link-local address.
        (tcp_accept, (socket.AF_INET6, "::", 8053)),
        (tcp_accept, (socket.AF_INET, metadata, 80)),
    ]
    threads = [
        threading.Thread(target=target, args=args, daemon=True)
        for target, args in services
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()


if __name__ == "__main__":
    main()
