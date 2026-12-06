// Threats: this command reads a capture file. It does not open an interface,
// and it does not import the live pcap package. A symlink, a device node,
// and a name with no slash that is not a regular file are refused. The
// reader accepts a classic pcap. Snaplen, packet count, captured bytes,
// and flow count are capped so a hostile file cannot allocate without
// bound. Gzip is expanded by the reader and is subject to the same caps.
// The audit line carries the path and counts, never packet bytes. Not
// covered: pcapng.
package vbin

import (
	"context"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"

	"github.com/afterdarksys/adssh/security"
)

func init() { security.Register(pcapBinary{}) }

type pcapBinary struct{}

func (pcapBinary) Name() string { return "pcap" }

func (pcapBinary) Description() string {
	return "Read flows and DNS names from a pcap file"
}

func (pcapBinary) Usage() string {
	return `pcap FILE

Read a classic pcap file and print one line per flow, plus DNS names.
The file is opened read-only. A block device is refused. A name with no
slash, such as eth0, is refused unless that regular file exists. pcapng
is outside this command.`
}

const pcapMaxSnaplen = 65535

var (
	pcapMaxFileBytes int64 = 32 << 20
	pcapMaxPackets         = 4096
	pcapMaxCapture         = 32 << 20
	pcapMaxFlows           = 256
	pcapMaxDNS             = 32
)

func (pcapBinary) Run(ctx context.Context, args []string) error {
	if len(args) != 2 {
		return fmt.Errorf("pcap: usage: %s", pcapBinary{}.Usage())
	}
	path := args[1]
	if err := refusePcapInterface(path); err != nil {
		return err
	}
	f, err := openObserveFile(path, pcapMaxFileBytes)
	if err != nil {
		return fmt.Errorf("pcap: %w", err)
	}
	defer f.Close()
	report, packets, captured, flows, err := readPcap(f)
	if err != nil {
		return err
	}
	event := fmt.Sprintf("PCAP_READ path=%s packets=%d bytes=%d flows=%d", path, packets, captured, flows)
	return emitObserved(ctx, event, report)
}

func refusePcapInterface(path string) error {
	if path == "" || strings.HasPrefix(path, "-") {
		return fmt.Errorf("pcap: pass a capture file")
	}
	if strings.Contains(path, "/") {
		return nil
	}
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() {
		return fmt.Errorf("pcap: refusing %q; pass a capture file", path)
	}
	return nil
}

type pcapFlow struct {
	packets int
	bytes   int
}

func readPcap(f *os.File) (string, int, int, int, error) {
	var magic [4]byte
	if _, err := io.ReadFull(f, magic[:]); err != nil {
		return "", 0, 0, 0, fmt.Errorf("pcap: %w", err)
	}
	if magic == [4]byte{0x0a, 0x0d, 0x0d, 0x0a} {
		return "", 0, 0, 0, fmt.Errorf("pcap: pcapng is not accepted")
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return "", 0, 0, 0, fmt.Errorf("pcap: %w", err)
	}
	r, err := pcapgo.NewReader(f)
	if err != nil {
		return "", 0, 0, 0, fmt.Errorf("pcap: %w", err)
	}
	if r.Snaplen() == 0 || r.Snaplen() > pcapMaxSnaplen {
		return "", 0, 0, 0, fmt.Errorf("pcap: snaplen %d is not accepted", r.Snaplen())
	}
	flows := map[string]*pcapFlow{}
	dnsNames := map[string]struct{}{}
	packets := 0
	captured := 0
	truncated := false
	for {
		if packets >= pcapMaxPackets || captured >= pcapMaxCapture {
			truncated = true
			break
		}
		data, ci, err := r.ZeroCopyReadPacketData()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", 0, 0, 0, fmt.Errorf("pcap: %w", err)
		}
		if ci.CaptureLength < 0 || ci.CaptureLength > pcapMaxSnaplen {
			return "", 0, 0, 0, fmt.Errorf("pcap: capture length %d is not accepted", ci.CaptureLength)
		}
		if captured > pcapMaxCapture-ci.CaptureLength {
			truncated = true
			break
		}
		key, names := pcapFlowKey(data, r.LinkType())
		st := flows[key]
		if st == nil {
			if len(flows) >= pcapMaxFlows {
				truncated = true
				st = nil
			} else {
				st = &pcapFlow{}
				flows[key] = st
			}
		}
		if st != nil {
			st.packets++
			st.bytes += ci.CaptureLength
			for _, name := range names {
				if _, ok := dnsNames[name]; ok {
					continue
				}
				if len(dnsNames) >= pcapMaxDNS {
					truncated = true
					break
				}
				dnsNames[name] = struct{}{}
			}
		}
		packets++
		captured += ci.CaptureLength
	}
	return formatPcap(flows, dnsNames, packets, captured, truncated), packets, captured, len(flows), nil
}

func pcapFlowKey(data []byte, link layers.LinkType) (string, []string) {
	pkt := gopacket.NewPacket(data, link, gopacket.Default)
	netLayer := pkt.NetworkLayer()
	if netLayer == nil {
		return "other", nil
	}
	src, dst := netLayer.NetworkFlow().Endpoints()
	proto := "ip"
	var sport, dport string
	if tcp, ok := pkt.Layer(layers.LayerTypeTCP).(*layers.TCP); ok {
		proto = "tcp"
		sport = strconv.Itoa(int(tcp.SrcPort))
		dport = strconv.Itoa(int(tcp.DstPort))
	} else if udp, ok := pkt.Layer(layers.LayerTypeUDP).(*layers.UDP); ok {
		proto = "udp"
		sport = strconv.Itoa(int(udp.SrcPort))
		dport = strconv.Itoa(int(udp.DstPort))
	}
	var names []string
	if dns, ok := pkt.Layer(layers.LayerTypeDNS).(*layers.DNS); ok {
		for _, q := range dns.Questions {
			if name := cleanDNS(string(q.Name)); name != "" {
				names = append(names, name)
			}
		}
	}
	return proto + " " + hostPort(src.String(), sport) + " -> " + hostPort(dst.String(), dport), names
}

func hostPort(ip, port string) string {
	if port == "" {
		return ip
	}
	if strings.Contains(ip, ":") {
		return "[" + ip + "]:" + port
	}
	return ip + ":" + port
}

func cleanDNS(s string) string {
	s = strings.TrimSuffix(s, ".")
	if s == "" || len(s) > 253 {
		return ""
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-', r == '_':
		default:
			return ""
		}
	}
	return s
}

func formatPcap(flows map[string]*pcapFlow, dnsNames map[string]struct{}, packets, captured int, truncated bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "packets=%d bytes=%d flows=%d truncated=%t\n", packets, captured, len(flows), truncated)
	keys := make([]string, 0, len(flows))
	for k := range flows {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		st := flows[k]
		fmt.Fprintf(&b, "%s packets=%d bytes=%d\n", k, st.packets, st.bytes)
	}
	names := make([]string, 0, len(dnsNames))
	for name := range dnsNames {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		fmt.Fprintf(&b, "dns %s\n", name)
	}
	return b.String()
}
