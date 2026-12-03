package security

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/diskfs/go-diskfs"
	"github.com/diskfs/go-diskfs/disk"
	"github.com/diskfs/go-diskfs/filesystem"
)

func TestImageListAndCat(t *testing.T) {
	img := writeFatImage(t, t.TempDir())
	var parts bytes.Buffer
	if err := (imageBinary{}).Run(keysCtx(t, &parts), []string{"image", "partitions", img}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(parts.String(), "whole-disk ") || !strings.Contains(parts.String(), "filesystem=fat32") {
		t.Fatalf("partitions: %s", parts.String())
	}
	var ls bytes.Buffer
	if err := (imageBinary{}).Run(keysCtx(t, &ls), []string{"image", "ls", img}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(ls.String(), "file ") || !strings.Contains(ls.String(), "hello.txt") {
		t.Fatalf("ls: %s", ls.String())
	}
	var cat bytes.Buffer
	if err := (imageBinary{}).Run(keysCtx(t, &cat), []string{"image", "cat", img, "/hello.txt"}); err != nil {
		t.Fatal(err)
	}
	if cat.String() != "hello-adssh" {
		t.Fatalf("cat: %q", cat.String())
	}
}

func TestImageRefusesSymlinkDeviceAndEscape(t *testing.T) {
	dir := t.TempDir()
	img := writeFatImage(t, dir)
	before, err := os.ReadFile(img)
	if err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "disk.link")
	if err := os.Symlink(img, link); err != nil {
		t.Fatal(err)
	}
	var stdout bytes.Buffer
	ctx := keysCtx(t, &stdout)
	if err := (imageBinary{}).Run(ctx, []string{"image", "partitions", link}); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("symlink err=%v", err)
	}
	if err := (imageBinary{}).Run(ctx, []string{"image", "cat", img, "/../../etc/passwd"}); err == nil || !strings.Contains(err.Error(), "refusing") {
		t.Fatalf("escape err=%v", err)
	}
	if err := (imageBinary{}).Run(ctx, []string{"image", "partitions", "/dev/null"}); err == nil || !strings.Contains(err.Error(), "regular file") {
		t.Fatalf("device err=%v", err)
	}
	after, err := os.ReadFile(img)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) || stdout.Len() != 0 || strings.Contains(stdout.String(), "root:") {
		t.Fatal("image read changed the file or printed host or image bytes")
	}
	var cat bytes.Buffer
	if err := (imageBinary{}).Run(keysCtx(t, &cat), []string{"image", "cat", img, "/hello.txt"}); err != nil {
		t.Fatal(err)
	}
	if cat.String() != "hello-adssh" {
		t.Fatalf("target changed: %q", cat.String())
	}
}

func TestImageRejectsWriteCommandAndGarbage(t *testing.T) {
	dir := t.TempDir()
	img := writeFatImage(t, dir)
	sum := sha256.Sum256(mustRead(t, img))
	var stdout bytes.Buffer
	err := (imageBinary{}).Run(keysCtx(t, &stdout), []string{"image", "format", img})
	if err == nil || !strings.Contains(err.Error(), "unknown command") || stdout.Len() != 0 {
		t.Fatalf("format err=%v stdout=%q", err, stdout.String())
	}
	if sha256.Sum256(mustRead(t, img)) != sum {
		t.Fatal("format changed the image")
	}
	garbage := filepath.Join(dir, "garbage.img")
	if err := os.WriteFile(garbage, bytes.Repeat([]byte{0}, 8192), 0600); err != nil {
		t.Fatal(err)
	}
	err = (imageBinary{}).Run(keysCtx(t, &stdout), []string{"image", "partitions", garbage})
	if err == nil || !strings.Contains(err.Error(), "not a disk image") || stdout.Len() != 0 {
		t.Fatalf("garbage err=%v stdout=%q", err, stdout.String())
	}
}

func TestImageMissingGuestAndCatCap(t *testing.T) {
	img := writeFatImage(t, t.TempDir())
	var stdout bytes.Buffer
	err := (imageBinary{}).Run(keysCtx(t, &stdout), []string{"image", "cat", img, "/missing.txt"})
	if err == nil || stdout.Len() != 0 {
		t.Fatalf("missing err=%v stdout=%q", err, stdout.String())
	}
	prev := imageMaxCat
	imageMaxCat = 4
	t.Cleanup(func() { imageMaxCat = prev })
	err = (imageBinary{}).Run(keysCtx(t, &stdout), []string{"image", "cat", img, "/hello.txt"})
	if err == nil || !strings.Contains(err.Error(), "larger") || stdout.Len() != 0 {
		t.Fatalf("cap err=%v stdout=%q", err, stdout.String())
	}
}

func TestImageEntryCap(t *testing.T) {
	img := writeFatImage(t, t.TempDir())
	prev := imageMaxEntries
	imageMaxEntries = 0
	t.Cleanup(func() { imageMaxEntries = prev })
	var stdout bytes.Buffer
	err := (imageBinary{}).Run(keysCtx(t, &stdout), []string{"image", "ls", img})
	if err == nil || !strings.Contains(err.Error(), "too many") || stdout.Len() != 0 {
		t.Fatalf("err=%v stdout=%q", err, stdout.String())
	}
}

func TestImageAuditFailurePrintsNothing(t *testing.T) {
	prev := observeAudit
	observeAudit = func(string) error { return io.ErrClosedPipe }
	t.Cleanup(func() { observeAudit = prev })
	img := writeFatImage(t, t.TempDir())
	var stdout bytes.Buffer
	err := (imageBinary{}).Run(keysCtx(t, &stdout), []string{"image", "cat", img, "hello.txt"})
	if err == nil || stdout.Len() != 0 {
		t.Fatalf("err=%v stdout=%q", err, stdout.String())
	}
}

func TestImageRefusesOversizedFAT(t *testing.T) {
	dir := t.TempDir()
	img := filepath.Join(dir, "fat.img")
	body := make([]byte, 4096)
	binary.LittleEndian.PutUint16(body[11:13], 512)
	binary.LittleEndian.PutUint32(body[36:40], 0x00ffffff)
	binary.LittleEndian.PutUint16(body[42:44], 0)
	body[66] = 0x29
	body[510], body[511] = 0x55, 0xaa
	if err := os.WriteFile(img, body, 0600); err != nil {
		t.Fatal(err)
	}
	var stdout bytes.Buffer
	err := (imageBinary{}).Run(keysCtx(t, &stdout), []string{"image", "partitions", img})
	if err == nil || !strings.Contains(err.Error(), "refusing filesystem header") || stdout.Len() != 0 {
		t.Fatalf("err=%v stdout=%q", err, stdout.String())
	}
}

func TestImageRefusesOversizedISOExt4AndSquash(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		name string
		body []byte
	}{
		{"iso-path-table", isoHeader(t, 0x7fffffff, true)},
		{"iso-no-terminator", isoHeader(t, 512, false)},
		{"ext4-gdt", ext4Header(1, 0x00ffffff, 64)},
		{"ext4-zero-group", ext4Header(0, 100, 32)},
		{"squash-fragments", squashHeader(0x0fffffff)},
	}
	for _, tc := range cases {
		img := filepath.Join(dir, tc.name+".img")
		if err := os.WriteFile(img, tc.body, 0o600); err != nil {
			t.Fatal(err)
		}
		var stdout bytes.Buffer
		err := (imageBinary{}).Run(keysCtx(t, &stdout), []string{"image", "partitions", img})
		if err == nil || !strings.Contains(err.Error(), "refusing filesystem header") || stdout.Len() != 0 {
			t.Fatalf("%s err=%v stdout=%q", tc.name, err, stdout.String())
		}
	}
}

func TestImageSmallHeaderIsNotRefused(t *testing.T) {
	dir := t.TempDir()
	plain := filepath.Join(dir, "plain.img")
	if err := os.WriteFile(plain, make([]byte, 512), 0o600); err != nil {
		t.Fatal(err)
	}
	iso := filepath.Join(dir, "iso.img")
	if err := os.WriteFile(iso, isoHeader(t, 512, true), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, img := range []string{plain, iso} {
		var stdout bytes.Buffer
		err := (imageBinary{}).Run(keysCtx(t, &stdout), []string{"image", "partitions", img})
		if err == nil || strings.Contains(err.Error(), "refusing filesystem header") || stdout.Len() != 0 {
			t.Fatalf("%s err=%v stdout=%q", img, err, stdout.String())
		}
	}
}

func isoHeader(t *testing.T, pathTable uint32, terminator bool) []byte {
	t.Helper()
	const (
		systemArea = 32 * 1024
		vdSize     = 2048
	)
	n := systemArea + vdSize
	if !terminator {
		n = systemArea + 16*vdSize
	} else {
		n = systemArea + 2*vdSize
	}
	body := make([]byte, n)
	writeVD := func(i int, kind byte) {
		off := systemArea + i*vdSize
		body[off] = kind
		copy(body[off+1:off+6], "CD001")
		if kind == 1 {
			binary.LittleEndian.PutUint32(body[off+132:off+136], pathTable)
			binary.BigEndian.PutUint32(body[off+136:off+140], pathTable)
		}
	}
	if terminator {
		writeVD(0, 1)
		writeVD(1, 255)
		return body
	}
	for i := 0; i < 16; i++ {
		writeVD(i, 1)
	}
	return body
}

func ext4Header(blocksPerGroup, blockCount uint32, gdSize uint16) []byte {
	body := make([]byte, 2048)
	sb := 1024
	binary.LittleEndian.PutUint32(body[sb+0x4:sb+0x8], blockCount)
	binary.LittleEndian.PutUint32(body[sb+0x20:sb+0x24], blocksPerGroup)
	binary.LittleEndian.PutUint16(body[sb+0x38:sb+0x3a], 0xef53)
	binary.LittleEndian.PutUint16(body[sb+0xfe:sb+0x100], gdSize)
	return body
}

func squashHeader(fragments uint32) []byte {
	body := make([]byte, 96)
	binary.LittleEndian.PutUint32(body[0:4], 0x73717368)
	binary.LittleEndian.PutUint32(body[16:20], fragments)
	binary.LittleEndian.PutUint16(body[28:30], 4)
	return body
}

func TestImageSourceIsReadOnly(t *testing.T) {
	src, err := os.ReadFile("vbin_image.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, banned := range []string{"CreateFilesystem", "diskfs.Create", "Partition(", ".Write("} {
		if bytes.Contains(src, []byte(banned)) {
			t.Fatalf("image source contains %s", banned)
		}
	}
}

func writeFatImage(t *testing.T, dir string) string {
	t.Helper()
	img := filepath.Join(dir, "disk.img")
	d, err := diskfs.Create(img, 10*1024*1024, diskfs.SectorSizeDefault)
	if err != nil {
		t.Fatal(err)
	}
	fs, err := d.CreateFilesystem(disk.FilesystemSpec{
		Partition:   0,
		FSType:      filesystem.TypeFat32,
		VolumeLabel: "ADSSH",
	})
	if err != nil {
		t.Fatal(err)
	}
	f, err := fs.OpenFile("/hello.txt", os.O_CREATE|os.O_RDWR)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write([]byte("hello-adssh")); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if err := fs.Close(); err != nil {
		t.Fatal(err)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	return img
}

func TestImageVerifyManifest(t *testing.T) {
	dir := t.TempDir()
	img := writeFatImage(t, dir)
	sum := sha256.Sum256([]byte("hello-adssh"))
	now := time.Now().Unix()
	manifest := filepath.Join(dir, "manifest.json")
	keys := filepath.Join(dir, "keys")
	writeSignedManifest(t, manifest, keys, imageManifest{
		V: 1, Iat: now, Exp: now + 3600,
		Paths: []imageManifestFile{{Path: "/hello.txt", SHA256: hex.EncodeToString(sum[:])}},
	})
	var stdout bytes.Buffer
	if err := (imageBinary{}).Run(keysCtx(t, &stdout), []string{"image", "verify", img, manifest, "--key", keys}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout.String(), "checked=1 mismatch=0") || !strings.Contains(stdout.String(), "ok /hello.txt") {
		t.Fatalf("stdout=%s", stdout.String())
	}

	stdout.Reset()
	writeSignedManifest(t, manifest, keys, imageManifest{
		V: 1, Iat: now, Exp: now + 3600,
		Paths: []imageManifestFile{{Path: "/hello.txt", SHA256: strings.Repeat("ab", 32)}},
	})
	err := (imageBinary{}).Run(keysCtx(t, &stdout), []string{"image", "verify", img, manifest, "--key", keys})
	if err == nil || !strings.Contains(err.Error(), "does not match") || !strings.Contains(stdout.String(), "mismatch /hello.txt") {
		t.Fatalf("err=%v stdout=%s", err, stdout.String())
	}

	stdout.Reset()
	wrong := filepath.Join(dir, "wrong")
	pub, _, err2 := ed25519.GenerateKey(rand.Reader)
	if err2 != nil {
		t.Fatal(err2)
	}
	if err := os.WriteFile(wrong, []byte("ops=ed25519:"+base64.StdEncoding.EncodeToString(pub)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	err = (imageBinary{}).Run(keysCtx(t, &stdout), []string{"image", "verify", img, manifest, "--key", wrong})
	if err == nil || !strings.Contains(err.Error(), "refusing manifest") || stdout.Len() != 0 {
		t.Fatalf("err=%v stdout=%q", err, stdout.String())
	}

	stdout.Reset()
	writeSignedManifest(t, manifest, keys, imageManifest{
		V: 1, Iat: now - 7200, Exp: now - 3600,
		Paths: []imageManifestFile{{Path: "/hello.txt", SHA256: hex.EncodeToString(sum[:])}},
	})
	err = (imageBinary{}).Run(keysCtx(t, &stdout), []string{"image", "verify", img, manifest, "--key", keys})
	if err == nil || stdout.Len() != 0 {
		t.Fatalf("expired err=%v stdout=%q", err, stdout.String())
	}

	stdout.Reset()
	writeSignedManifest(t, manifest, keys, imageManifest{
		V: 1, Iat: now, Exp: now + 3600,
		Paths: []imageManifestFile{{Path: "/../hello.txt", SHA256: hex.EncodeToString(sum[:])}},
	})
	err = (imageBinary{}).Run(keysCtx(t, &stdout), []string{"image", "verify", img, manifest, "--key", keys})
	if err == nil || stdout.Len() != 0 {
		t.Fatalf("dotdot err=%v stdout=%q", err, stdout.String())
	}
}

func writeSignedManifest(t *testing.T, manifest, keys string, doc imageManifest) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(priv, payload)
	env, err := json.Marshal(map[string]any{
		"payload": base64.StdEncoding.EncodeToString(payload),
		"sigs": []map[string]string{{
			"kid": "ops",
			"sig": base64.StdEncoding.EncodeToString(sig),
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manifest, env, 0600); err != nil {
		t.Fatal(err)
	}
	line := "ops=ed25519:" + base64.StdEncoding.EncodeToString(pub) + "\n"
	if err := os.WriteFile(keys, []byte(line), 0600); err != nil {
		t.Fatal(err)
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
