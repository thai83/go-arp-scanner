# Go Linux ARP Scanner (AF_PACKET & Kernel Neighbor Table)

A low-level Linux networking utility written in Go that builds Layer 2 Ethernet and ARP frames from scratch, sends them over `AF_PACKET` raw sockets, and writes resolved entries into the Linux kernel neighbor table via `ioctl` (`SIOCSARP`).

It uses the Go standard library (`net/netip`, `encoding/binary`) plus `golang.org/x/sys/unix`, with no high-level packet-capture wrappers. The project demonstrates wire-level protocol handling and OS network stack integration in idiomatic Go.

**Related implementations:** the same tool in C and C++17 lives in [linux-raw-socket-arp](https://github.com/thai83/linux-raw-socket-arp).

## How It Works

1. **Interface discovery:** Enumerates active, non-loopback IPv4 Ethernet interfaces with `net.Interfaces()` and picks the one whose subnet contains the target (or uses the interface you specify).
2. **Kernel cache lookup:** Reads `/proc/net/arp` to check for an existing, completed MAC entry before sending anything on the wire.
3. **Frame crafting:** Serializes a 42-byte Ethernet + ARP Who-Has frame in network byte order (`encoding/binary`) and transmits it over a bound `AF_PACKET` / `SOCK_RAW` socket.
4. **Reply filtering and timeout:** Applies a receive timeout (`SO_RCVTIMEO`), keeps only ARP replies (EtherType `0x0806`, opcode 2) from the target IP, and flags locally administered (randomized) MAC addresses.
5. **Kernel neighbor table injection:** Inserts the discovered IP-to-MAC mapping into the kernel neighbor cache with `unix.Syscall` and `SIOCSARP`.

## Requirements

- **OS:** Linux (tested on Ubuntu under Windows 11 WSL2 with mirrored networking)
- **Go:** 1.21 or later (check `go.mod`)
- **Privileges:** root, or the capabilities `CAP_NET_RAW` and `CAP_NET_ADMIN`

## Setup & Build

### 1. Enable WSL2 mirrored networking (Windows 11 only)

The default WSL2 NAT mode blocks Layer 2 broadcast traffic (including ARP) from reaching physical LAN devices. Add this to `%UserProfile%\.wslconfig`:

```ini
[wsl2]
networkingMode=mirrored
```

Then restart WSL from PowerShell or Command Prompt:

```powershell
wsl --shutdown
```

### 2. Build

Build inside the Linux filesystem (for example `~/`), not under `/mnt/c`, because file capabilities don't work on Windows-mounted drives.

```bash
git clone https://github.com/thai83/go-arp-scanner.git
cd go-arp-scanner
go mod tidy
go build -o arpscan.
```

### 3. Grant capabilities

Avoid running as root by granting only what the binary needs. Repeat this after every rebuild, since rebuilding clears file capabilities.

```bash
sudo setcap 'cap_net_raw,cap_net_admin+ep'./arpscan
```

## Usage

Run against an IPv4 host on your local subnet, optionally naming an interface:

```bash
./arpscan 192.168.1.254
# or specify an interface:
./arpscan 192.168.1.254 eth1
```

### Example output

```text
Using interface eth1 (192.168.1.235 / 50:bb:b5:xx:xx:xx)
Cache miss for 192.168.1.254; sending raw ARP request...
ARP Reply received: 192.168.1.254 is at 48:e2:ad:xx:xx:xx
Inserted 192.168.1.254 -> 48:e2:ad:xx:xx:xx into kernel neighbor table on eth1
```

## Verifying & Resetting the Kernel ARP Table

Inspect the neighbor cache:

```bash
cat /proc/net/arp
```

Delete an entry to force a fresh lookup on the next run:

```bash
sudo ip neigh del 192.168.1.254 dev eth1
```

## Limitations

- Resolves one IPv4 target per run (no subnet sweep).
- Works on the local Ethernet segment only; ARP is never routed.
- Linux only (uses `AF_PACKET` and `SIOCSARP`).
- Reads the kernel cache by parsing `/proc/net/arp`.

## Responsible Use

This tool sends raw ARP frames and modifies the kernel neighbor table. Use it only on networks you own or have permission to test.
