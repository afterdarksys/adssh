package security

import (
	"bytes"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPcapFlowAndDNS(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "one.pcap")
	writeClassicPcap(t, path, [][]byte{udpQueryFrame("example.com")})
	var stdout bytes.Buffer
	if err := (pcapBinary{}).Run(keysCtx(t, &stdout), []string{"pcap", path}); err != nil {
		t.Fatal(err)
	}
	out := stdout.String()
	if !strings.Contains(out, "packets=1 ") || !strings.Contains(out, "truncated=false") {
		t.Fatalf("summary: %s", out)
	}
	if !strings.Contains(out, "udp 10.0.0.1:12345 -> 10.0.0.2:53 ") {
		t.Fatalf("flow: %s", out)
	}
	if !strings.Contains(out, "dns example.com\n") {
		t.Fatalf("dns: %s", out)
	}
}

func TestPcapHeaderOnly(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "empty.pcap")
	writeClassicPcap(t, path, nil)
	var stdout bytes.Buffer
	if err := (pcapBinary{}).Run(keysCtx(t, &stdout), []string{"pcap", path}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout.String(), "packets=0 ") {
		t.Fatalf("stdout: %s", stdout.String())
	}
}

func TestPcapRefusesInterface(t *testing.T) {
	t.Chdir(t.TempDir())
	var stdout bytes.Buffer
	err := (pcapBinary{}).Run(keysCtx(t, &stdout), []string{"pcap", "eth0"})
	if err == nil || !strings.Contains(err.Error(), "refusing") {
		t.Fatalf("err=%v", err)
	}
	if stdout.Len() != 0 {
		t.Fatalf("stdout: %s", stdout.String())
	}
}

func TestPcapReadsFileNamedEth0(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	writeClassicPcap(t, "eth0", [][]byte{udpQueryFrame("example.com")})
	var stdout bytes.Buffer
	if err := (pcapBinary{}).Run(keysCtx(t, &stdout), []string{"pcap", "eth0"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout.String(), "dns example.com\n") {
		t.Fatalf("stdout: %s", stdout.String())
	}
}

func TestPcapRefusesSymlink(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "one.pcap")
	writeClassicPcap(t, path, [][]byte{udpQueryFrame("example.com")})
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.pcap")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	var stdout bytes.Buffer
	err = (pcapBinary{}).Run(keysCtx(t, &stdout), []string{"pcap", link})
	if err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("err=%v", err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) || stdout.Len() != 0 {
		t.Fatal("symlink read changed the target or printed output")
	}
}

func TestPcapRefusesDeviceAndDirectory(t *testing.T) {
	var stdout bytes.Buffer
	ctx := keysCtx(t, &stdout)
	if err := (pcapBinary{}).Run(ctx, []string{"pcap", "/dev/null"}); err == nil || !strings.Contains(err.Error(), "regular file") {
		t.Fatalf("device err=%v", err)
	}
	if err := (pcapBinary{}).Run(ctx, []string{"pcap", t.TempDir()}); err == nil || !strings.Contains(err.Error(), "regular file") {
		t.Fatalf("dir err=%v", err)
	}
	if stdout.Len() != 0 {
		t.Fatalf("stdout: %s", stdout.String())
	}
}

func TestPcapRejectsGarbagePcapngAndShortPacket(t *testing.T) {
	dir := t.TempDir()
	cases := map[string][]byte{
		"garbage.pcap": []byte("this is not a capture"),
		"ng.pcap":      {0x0a, 0x0d, 0x0d, 0x0a, 0, 0, 0, 0},
		"short.pcap":   shortPcap(),
	}
	for name, body := range cases {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, body, 0600); err != nil {
			t.Fatal(err)
		}
		var stdout bytes.Buffer
		err := (pcapBinary{}).Run(keysCtx(t, &stdout), []string{"pcap", path})
		if err == nil || stdout.Len() != 0 {
			t.Fatalf("%s err=%v stdout=%q", name, err, stdout.String())
		}
	}
}

func TestPcapRejectsHugeSnaplen(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "wide.pcap")
	var buf bytes.Buffer
	writePcapHeader(&buf, 1<<24)
	if err := os.WriteFile(path, buf.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	var stdout bytes.Buffer
	err := (pcapBinary{}).Run(keysCtx(t, &stdout), []string{"pcap", path})
	if err == nil || !strings.Contains(err.Error(), "snaplen") || stdout.Len() != 0 {
		t.Fatalf("err=%v stdout=%q", err, stdout.String())
	}
}

func TestPcapFileCap(t *testing.T) {
	prev := pcapMaxFileBytes
	pcapMaxFileBytes = 16
	t.Cleanup(func() { pcapMaxFileBytes = prev })
	dir := t.TempDir()
	path := filepath.Join(dir, "one.pcap")
	writeClassicPcap(t, path, nil)
	var stdout bytes.Buffer
	err := (pcapBinary{}).Run(keysCtx(t, &stdout), []string{"pcap", path})
	if err == nil || !strings.Contains(err.Error(), "limit") || stdout.Len() != 0 {
		t.Fatalf("err=%v stdout=%q", err, stdout.String())
	}
}

func TestPcapPacketCap(t *testing.T) {
	prev := pcapMaxPackets
	pcapMaxPackets = 1
	t.Cleanup(func() { pcapMaxPackets = prev })
	dir := t.TempDir()
	path := filepath.Join(dir, "two.pcap")
	frame := udpQueryFrame("example.com")
	writeClassicPcap(t, path, [][]byte{frame, frame})
	var stdout bytes.Buffer
	if err := (pcapBinary{}).Run(keysCtx(t, &stdout), []string{"pcap", path}); err != nil {
		t.Fatal(err)
	}
	out := stdout.String()
	if !strings.Contains(out, "packets=1 ") || !strings.Contains(out, "truncated=true") {
		t.Fatalf("stdout: %s", out)
	}
}

func TestPcapAuditFailurePrintsNothing(t *testing.T) {
	prev := observeAudit
	observeAudit = func(string) error { return io.ErrClosedPipe }
	t.Cleanup(func() { observeAudit = prev })
	dir := t.TempDir()
	path := filepath.Join(dir, "one.pcap")
	writeClassicPcap(t, path, [][]byte{udpQueryFrame("example.com")})
	var stdout bytes.Buffer
	err := (pcapBinary{}).Run(keysCtx(t, &stdout), []string{"pcap", path})
	if err == nil || stdout.Len() != 0 {
		t.Fatalf("err=%v stdout=%q", err, stdout.String())
	}
}

func TestPcapSourceHasNoLiveCapture(t *testing.T) {
	src, err := os.ReadFile("vbin_pcap.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, banned := range []string{"gopacket/pcap\"", "OpenLive", "pcap.OpenOffline"} {
		if bytes.Contains(src, []byte(banned)) {
			t.Fatalf("pcap source contains %s", banned)
		}
	}
}

func writeClassicPcap(t *testing.T, path string, packets [][]byte) {
	t.Helper()
	var buf bytes.Buffer
	writePcapHeader(&buf, 65535)
	for _, p := range packets {
		if err := binary.Write(&buf, binary.LittleEndian, uint32(0)); err != nil {
			t.Fatal(err)
		}
		if err := binary.Write(&buf, binary.LittleEndian, uint32(0)); err != nil {
			t.Fatal(err)
		}
		if err := binary.Write(&buf, binary.LittleEndian, uint32(len(p))); err != nil {
			t.Fatal(err)
		}
		if err := binary.Write(&buf, binary.LittleEndian, uint32(len(p))); err != nil {
			t.Fatal(err)
		}
		if _, err := buf.Write(p); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(path, buf.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
}

func writePcapHeader(buf *bytes.Buffer, snaplen uint32) {
	_ = binary.Write(buf, binary.LittleEndian, uint32(0xa1b2c3d4))
	_ = binary.Write(buf, binary.LittleEndian, uint16(2))
	_ = binary.Write(buf, binary.LittleEndian, uint16(4))
	_ = binary.Write(buf, binary.LittleEndian, uint32(0))
	_ = binary.Write(buf, binary.LittleEndian, uint32(0))
	_ = binary.Write(buf, binary.LittleEndian, snaplen)
	_ = binary.Write(buf, binary.LittleEndian, uint32(1))
}

func shortPcap() []byte {
	var buf bytes.Buffer
	writePcapHeader(&buf, 65535)
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0))
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0))
	_ = binary.Write(&buf, binary.LittleEndian, uint32(100))
	_ = binary.Write(&buf, binary.LittleEndian, uint32(100))
	buf.Write([]byte{1, 2, 3, 4})
	return buf.Bytes()
}

func udpQueryFrame(name string) []byte {
	payload := dnsQuery(name)
	udpLen := 8 + len(payload)
	ipLen := 20 + udpLen
	ip := make([]byte, 20)
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(ipLen))
	ip[8] = 64
	ip[9] = 17
	copy(ip[12:16], []byte{10, 0, 0, 1})
	copy(ip[16:20], []byte{10, 0, 0, 2})
	binary.BigEndian.PutUint16(ip[10:12], ipChecksum(ip))
	udp := make([]byte, udpLen)
	binary.BigEndian.PutUint16(udp[0:2], 12345)
	binary.BigEndian.PutUint16(udp[2:4], 53)
	binary.BigEndian.PutUint16(udp[4:6], uint16(udpLen))
	copy(udp[8:], payload)
	eth := make([]byte, 14+len(ip)+len(udp))
	for i := 0; i < 6; i++ {
		eth[i] = 0xff
	}
	eth[6] = 0x02
	eth[12], eth[13] = 0x08, 0x00
	copy(eth[14:], ip)
	copy(eth[34:], udp)
	return eth
}

func dnsQuery(name string) []byte {
	q := []byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	for _, label := range strings.Split(name, ".") {
		q = append(q, byte(len(label)))
		q = append(q, label...)
	}
	return append(q, 0, 0, 1, 0, 1)
}

func ipChecksum(h []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(h); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(h[i : i+2]))
	}
	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}
