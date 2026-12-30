# Packet Analyser

A Linux command-line tool in C++ that captures live network traffic and decodes the Ethernet, IPv4, TCP and UDP headers of each packet from the raw bytes. It uses raw sockets directly, without libpcap.

![Architecture: capture, decode, filter, print](docs/architecture.svg)

```console
$ ./build/analyser -r tests/captures/lan.pcap -P 8080
#3  22:00:44.011812  74 bytes
  Ethernet  02:00:00:00:00:01 -> 02:00:00:00:00:02  type 0x0800
  IPv4      10.0.0.1 -> 10.0.0.2  proto 6  ttl 64  len 60
  TCP       44432 -> 8080  [SYN]  seq 3693601273  ack 0  win 64240  payload 0

#4  22:00:44.011832  74 bytes
  Ethernet  02:00:00:00:00:02 -> 02:00:00:00:00:01  type 0x0800
  IPv4      10.0.0.2 -> 10.0.0.1  proto 6  ttl 64  len 60
  TCP       8080 -> 44432  [SYN, ACK]  seq 3063209862  ack 3693601274  win 65160  payload 0
...
```

## Usage

Needs Linux, `make` and GCC 13 or later.

```sh
make
sudo ./build/analyser -i eth0                  # live traffic, until Ctrl+C
sudo ./build/analyser -i eth0 -p tcp -P 443    # only TCP port 443
./build/analyser -r tests/captures/lan.pcap    # a saved capture, no root needed
```

## How it works

- **Capture:** an `AF_PACKET` raw socket delivers whole frames, starting at the Ethernet header. Saved `.pcap` files go through the same interface.
- **Decode:** each header is a packed struct laid over the received bytes, so fields are read in place. Pointer arithmetic finds the next header, and `ntohs`/`ntohl` convert from network byte order.
- **Safety:** lengths inside a packet come from the sender, so each one is checked before the header is used. Malformed packets are reported, not trusted.

## Tests

`make test` decodes saved captures, including 15 malformed packets, compares the output with what is expected, and checks ports, flags and sizes against `tcpdump`.

## Limits

IPv6 and ARP are shown at the Ethernet layer only. Fragments are not reassembled and checksums are not verified.
