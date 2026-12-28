//go:build linux

package main

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	ethHeaderLen   = 14
	arpPayloadLen  = 28
	arpFrameLen    = ethHeaderLen + arpPayloadLen
	etherTypeARP   = 0x0806
	etherTypeIPv4  = 0x0800
	hwTypeEthernet = 1
	arpOpRequest   = 1
	arpOpReply     = 2

	// Linux ioctl constants for kernel neighbor cache management
	siocsarp   = 0x8955
	atfCom     = 0x02 // Completed entry
	atfPerm    = 0x04 // Permanent entry (optional; omit for dynamic timeout)
	arphrdEnet = 1
)

var broadcastMAC = [6]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}

// arpPacket represents a 28-byte Ethernet/IPv4 ARP payload.
type arpPacket struct {
	HType     uint16
	PType     uint16
	HLen      uint8
	PLen      uint8
	Operation uint16
	SenderMAC [6]byte
	SenderIP  [4]byte
	TargetMAC [6]byte
	TargetIP  [4]byte
}

func (p arpPacket) marshal() []byte {
	buf := make([]byte, arpPayloadLen)
	binary.BigEndian.PutUint16(buf[0:2], p.HType)
	binary.BigEndian.PutUint16(buf[2:4], p.PType)
	buf[4] = p.HLen
	buf[5] = p.PLen
	binary.BigEndian.PutUint16(buf[6:8], p.Operation)
	copy(buf[8:14], p.SenderMAC[:])
	copy(buf[14:18], p.SenderIP[:])
	copy(buf[18:24], p.TargetMAC[:])
	copy(buf[24:28], p.TargetIP[:])
	return buf
}

func parseARPPacket(buf []byte) (arpPacket, error) {
	if len(buf) < arpPayloadLen {
		return arpPacket{}, fmt.Errorf("short ARP payload: got %d bytes, want %d", len(buf), arpPayloadLen)
	}
	var p arpPacket
	p.HType = binary.BigEndian.Uint16(buf[0:2])
	p.PType = binary.BigEndian.Uint16(buf[2:4])
	p.HLen = buf[4]
	p.PLen = buf[5]
	p.Operation = binary.BigEndian.Uint16(buf[6:8])
	copy(p.SenderMAC[:], buf[8:14])
	copy(p.SenderIP[:], buf[14:18])
	copy(p.TargetMAC[:], buf[18:24])
	copy(p.TargetIP[:], buf[24:28])
	return p, nil
}

// linuxARPReq mirrors C's `struct arpreq` from <net/if_arp.h> for SIOCSARP ioctl calls.
type linuxARPReq struct {
	Pa      unix.RawSockaddrInet4
	Ha      unix.RawSockaddr
	Flags   int32
	Netmask unix.RawSockaddr
	Dev     [16]byte
}

func main() {
	if len(os.Args) < 2 || len(os.Args) > 3 {
		fmt.Fprintf(os.Stderr, "Usage: %s <target_ip> [interface]\n", os.Args[0])
		os.Exit(1)
	}

	targetIP, err := netip.ParseAddr(os.Args[1])
	if err != nil || !targetIP.Is4() {
		fmt.Fprintf(os.Stderr, "Invalid IPv4 address: %s\n", os.Args[1])
		os.Exit(1)
	}

	var ifaceName string
	if len(os.Args) == 3 {
		ifaceName = os.Args[2]
	}

	iface, srcIP, err := resolveInterface(ifaceName, targetIP)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Interface discovery failed: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("Using interface %s (%s / %s)\n", iface.Name, srcIP, iface.HardwareAddr)

	// 1. Inspect /proc/net/arp before crafting a raw packet
	if cachedMAC, ok := lookupKernelARPCache(targetIP, iface.Name); ok {
		fmt.Printf("Cache hit in /proc/net/arp: %s -> %s\n", targetIP, cachedMAC)
		return
	}
	fmt.Printf("Cache miss for %s; sending raw ARP request...\n", targetIP)

	// 2. Send raw ARP request and await reply
	resolvedMAC, err := sendAndReceiveARP(iface, srcIP, targetIP, 3*time.Second)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ARP resolution failed: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("ARP Reply received: %s is at %s\n", targetIP, resolvedMAC)
	if isLocallyAdministeredMAC(resolvedMAC) {
		fmt.Println("Note: Locally administered/randomized MAC detected (2nd hex nibble is 2, 6, A, or E).")
	}

	// 3. Populate kernel neighbor table via SIOCSARP ioctl
	if err := insertKernelARPEntry(iface.Name, targetIP, resolvedMAC); err != nil {
		fmt.Fprintf(os.Stderr, "Warning: failed to update kernel ARP cache: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("Inserted %s -> %s into kernel neighbor table on %s\n", targetIP, resolvedMAC, iface.Name)
}

// resolveInterface finds the requested interface or auto-selects an active non-loopback IPv4 interface.
func resolveInterface(preferredName string, targetIP netip.Addr) (*net.Interface, netip.Addr, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, netip.Addr{}, err
	}

	var fallbackIface *net.Interface
	var fallbackIP netip.Addr

	for i := range ifaces {
		iface := &ifaces[i]
		if preferredName != "" && iface.Name != preferredName {
			continue
		}
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 || len(iface.HardwareAddr) != 6 {
			continue
		}

		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}
			v4 := ipNet.IP.To4()
			if v4 == nil {
				continue
			}
			parsedIP, ok := netip.AddrFromSlice(v4)
			if !ok {
				continue
			}

			// Prefer interface whose subnet contains targetIP
			if ipNet.Contains(targetIP.AsSlice()) {
				return iface, parsedIP, nil
			}
			if fallbackIface == nil {
				fallbackIface = iface
				fallbackIP = parsedIP
			}
		}
	}

	if fallbackIface != nil {
		return fallbackIface, fallbackIP, nil
	}
	return nil, netip.Addr{}, errors.New("no suitable active IPv4 Ethernet interface found")
}

// lookupKernelARPCache parses /proc/net/arp for an existing complete entry.
func lookupKernelARPCache(targetIP netip.Addr, ifaceName string) (net.HardwareAddr, bool) {
	f, err := os.Open("/proc/net/arp")
	if err != nil {
		return nil, false
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	// Skip header line
	if !scanner.Scan() {
		return nil, false
	}

	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 6 {
			continue
		}
		ipStr, flags, macStr, dev := fields[0], fields[2], fields[3], fields[5]
		if ipStr == targetIP.String() && dev == ifaceName && flags != "0x0" && macStr != "00:00:00:00:00:00" {
			mac, err := net.ParseMAC(macStr)
			if err == nil {
				return mac, true
			}
		}
	}
	return nil, false
}

// sendAndReceiveARP opens an AF_PACKET raw socket, transmits an ARP Who-Has frame, and listens for the reply.
func sendAndReceiveARP(iface *net.Interface, srcIP, targetIP netip.Addr, timeout time.Duration) (net.HardwareAddr, error) {
	proto := htons(etherTypeARP)
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, int(proto))
	if err != nil {
		return nil, fmt.Errorf("socket(AF_PACKET): %w (did you set CAP_NET_RAW?)", err)
	}
	defer unix.Close(fd)

	sa := &unix.SockaddrLinklayer{
		Protocol: proto,
		Ifindex:  iface.Index,
		Halen:    6,
		Addr:     [8]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
	}

	if err := unix.Bind(fd, sa); err != nil {
		return nil, fmt.Errorf("bind interface %s: %w", iface.Name, err)
	}

	// Build 42-byte Ethernet + ARP frame
	frame := make([]byte, arpFrameLen)
	copy(frame[0:6], broadcastMAC[:])
	copy(frame[6:12], iface.HardwareAddr[:6])
	binary.BigEndian.PutUint16(frame[12:14], etherTypeARP)

	var srcMAC [6]byte
	copy(srcMAC[:], iface.HardwareAddr[:6])

	req := arpPacket{
		HType:     hwTypeEthernet,
		PType:     etherTypeIPv4,
		HLen:      6,
		PLen:      4,
		Operation: arpOpRequest,
		SenderMAC: srcMAC,
		SenderIP:  srcIP.As4(),
		TargetIP:  targetIP.As4(),
	}
	copy(frame[ethHeaderLen:], req.marshal())

	if err := unix.Sendto(fd, frame, 0, sa); err != nil {
		return nil, fmt.Errorf("sendto: %w", err)
	}

	// Apply socket receive timeout
	tv := unix.NsecToTimeval(timeout.Nanoseconds())
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
		return nil, fmt.Errorf("setsockopt SO_RCVTIMEO: %w", err)
	}

	deadline := time.Now().Add(timeout)
	rxBuf := make([]byte, 1500)

	for time.Now().Before(deadline) {
		n, _, err := unix.Recvfrom(fd, rxBuf, 0)
		if err != nil {
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EWOULDBLOCK) {
				break
			}
			return nil, fmt.Errorf("recvfrom: %w", err)
		}
		if n < arpFrameLen {
			continue
		}

		ethType := binary.BigEndian.Uint16(rxBuf[12:14])
		if ethType != etherTypeARP {
			continue
		}

		reply, err := parseARPPacket(rxBuf[ethHeaderLen:n])
		if err != nil {
			continue
		}

		if reply.Operation == arpOpReply && reply.SenderIP == targetIP.As4() {
			mac := make(net.HardwareAddr, 6)
			copy(mac, reply.SenderMAC[:])
			return mac, nil
		}
	}

	return nil, fmt.Errorf("timed out after %s waiting for ARP reply from %s", timeout, targetIP)
}

// insertKernelARPEntry updates the Linux neighbor cache via SIOCSARP ioctl.
func insertKernelARPEntry(ifaceName string, ip netip.Addr, mac net.HardwareAddr) error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err != nil {
		return fmt.Errorf("socket(AF_INET): %w", err)
	}
	defer unix.Close(fd)

	var req linuxARPReq
	req.Pa.Family = unix.AF_INET
	req.Pa.Addr = ip.As4()

	req.Ha.Family = arphrdEnet
	for i := 0; i < 6 && i < len(mac); i++ {
		req.Ha.Data[i] = int8(mac[i])
	}

	req.Flags = atfCom
	copy(req.Dev[:], ifaceName)

	_, _, errno := unix.Syscall(
		unix.SYS_IOCTL,
		uintptr(fd),
		uintptr(siocsarp),
		uintptr(unsafe.Pointer(&req)),
	)
	if errno != 0 {
		return fmt.Errorf("ioctl(SIOCSARP): %w (did you set CAP_NET_ADMIN?)", errno)
	}
	return nil
}

func isLocallyAdministeredMAC(mac net.HardwareAddr) bool {
	return len(mac) > 0 && (mac[0]&0x02) != 0
}

func htons(v uint16) uint16 {
	return (v<<8)&0xff00 | v>>8
}
