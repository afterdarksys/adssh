// Threats: this command reads a disk image. The file is opened read-only
// with O_NOFOLLOW and handed to the library as that file descriptor, so
// the library's path open is not used. A symlink and a device node are
// refused. There is no format, write, or partition subcommand. Guest
// paths are cleaned and a ".." segment is refused, so the library is not
// given a path that climbs out of the image. Directory listings and cat
// are capped. A FAT32 header whose table would be larger than the file,
// or larger than 32 MiB, is refused before the library allocates it.
// An ISO9660 primary descriptor whose path table is larger than 1 MiB,
// or whose volume descriptors never terminate, is refused the same way.
// An ext4 superblock whose group descriptor table would exceed 1 MiB,
// or whose blocks-per-group is zero, is refused before that allocation.
// A squashfs 4.0 superblock whose fragment index would exceed 1 MiB is
// refused before that allocation. The audit line carries the path, the
// operation, and counts, never file bytes. Not covered: deleted-file
// carving. The library reads the filesystem that is still there.
package vbin

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/diskfs/go-diskfs"
	filebackend "github.com/diskfs/go-diskfs/backend/file"
	"github.com/diskfs/go-diskfs/disk"
	"github.com/diskfs/go-diskfs/filesystem"
	"github.com/diskfs/go-diskfs/partition"

	"github.com/afterdarksys/adssh/security"
)

func init() { security.Register(imageBinary{}) }

type imageBinary struct{}

func (imageBinary) Name() string { return "image" }

func (imageBinary) Description() string {
	return "List partitions, read files, or check a signed manifest"
}

func (imageBinary) Usage() string {
	return `image partitions FILE
image ls FILE [PATH] [--part N]
image cat FILE PATH [--part N]
image verify FILE MANIFEST --key KEYFILE [--part N]

Read a disk image. partitions lists the table. When the file itself is a
filesystem, the whole-disk line names that filesystem. ls lists a directory
(PATH defaults to /). cat writes one file to stdout.
The image is opened read-only. A block device is refused.
verify compares guest files to an Ed25519-signed manifest. A bad signature
prints nothing.`
}

var (
	imageMaxBytes   int64 = 2 << 30
	imageMaxEntries       = 1000
	imageMaxCat           = 1 << 20
	imageMaxParts         = 128
)

func (imageBinary) Run(ctx context.Context, args []string) error {
	if len(args) < 2 {
		return fmt.Errorf("image: usage: %s", imageBinary{}.Usage())
	}
	if args[1] == "verify" {
		return imageVerify(ctx, args[2:])
	}
	switch args[1] {
	case "partitions", "ls", "cat":
	default:
		return fmt.Errorf("image: unknown command %q\nusage: %s", args[1], imageBinary{}.Usage())
	}
	partN, partSet, rest, err := splitImageArgs(args[2:])
	if err != nil {
		return err
	}
	switch args[1] {
	case "partitions":
		if partSet || len(rest) != 1 {
			return fmt.Errorf("image: usage: %s", imageBinary{}.Usage())
		}
		return imagePartitions(ctx, rest[0])
	case "ls":
		if len(rest) < 1 || len(rest) > 2 {
			return fmt.Errorf("image: usage: %s", imageBinary{}.Usage())
		}
		guest := "/"
		if len(rest) == 2 {
			guest = rest[1]
		}
		return imageLs(ctx, rest[0], guest, partN, partSet)
	default:
		if len(rest) != 2 {
			return fmt.Errorf("image: usage: %s", imageBinary{}.Usage())
		}
		return imageCat(ctx, rest[0], rest[1], partN, partSet)
	}
}

func splitImageArgs(args []string) (int, bool, []string, error) {
	partN := 0
	partSet := false
	var rest []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			rest = append(rest, args[i+1:]...)
			break
		}
		if a == "--part" {
			if partSet || i+1 >= len(args) {
				return 0, false, nil, fmt.Errorf("image: --part needs one partition number")
			}
			n, err := strconv.Atoi(args[i+1])
			if err != nil || n < 0 || n > imageMaxParts {
				return 0, false, nil, fmt.Errorf("image: --part needs one partition number")
			}
			partN = n
			partSet = true
			i++
			continue
		}
		if strings.HasPrefix(a, "-") {
			return 0, false, nil, fmt.Errorf("image: unknown flag %q", a)
		}
		rest = append(rest, a)
	}
	return partN, partSet, rest, nil
}

func openImage(path string) (*disk.Disk, error) {
	f, err := openObserveFile(path, imageMaxBytes)
	if err != nil {
		return nil, fmt.Errorf("image: %w", err)
	}
	d, err := diskfs.OpenBackend(filebackend.New(f, true))
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("image: %w", err)
	}
	return d, nil
}

func imagePartitions(ctx context.Context, imagePath string) error {
	d, err := openImage(imagePath)
	if err != nil {
		return err
	}
	defer d.Close()
	table, _ := d.GetPartitionTable()
	usable := usablePartitions(table)
	if len(usable) > imageMaxParts {
		return fmt.Errorf("image: too many partitions")
	}
	whole, wholeType, err := wholeDiskFS(d)
	if err != nil {
		return err
	}
	if len(usable) == 0 && wholeType == "" {
		return fmt.Errorf("image: not a disk image")
	}
	var b strings.Builder
	if table != nil && len(usable) > 0 {
		fmt.Fprintf(&b, "table=%s partitions=%d size=%d\n", oneLine(table.Type()), len(usable), d.Size)
		for _, up := range usable {
			fmt.Fprintf(&b, "part=%d start=%d size=%d uuid=%s\n", up.index, up.start, up.size, oneLine(up.uuid))
		}
	}
	if wholeType != "" {
		fmt.Fprintf(&b, "whole-disk size=%d filesystem=%s\n", d.Size, wholeType)
	}
	if whole != nil {
		whole.Close()
	}
	event := fmt.Sprintf("IMAGE_READ path=%s op=partitions part=0 entries=%d bytes=0", imagePath, len(usable))
	return emitObserved(ctx, event, b.String())
}

func imageLs(ctx context.Context, imagePath, guest string, partN int, partSet bool) error {
	guest, err := cleanGuest(guest)
	if err != nil {
		return err
	}
	d, fs, part, err := openImageFS(imagePath, partN, partSet)
	if err != nil {
		return err
	}
	defer d.Close()
	defer fs.Close()
	infos, err := readImageDir(fs, guest)
	if err != nil {
		return err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "part=%d path=%s entries=%d\n", part, guest, len(infos))
	sort.Slice(infos, func(i, j int) bool { return infos[i].Name() < infos[j].Name() })
	for _, info := range infos {
		if err := safeImageName(info.Name()); err != nil {
			return err
		}
		fmt.Fprintf(&b, "%s %d %s\n", imageKind(info), info.Size(), info.Name())
	}
	event := fmt.Sprintf("IMAGE_READ path=%s op=ls part=%d entries=%d bytes=0", imagePath, part, len(infos))
	return emitObserved(ctx, event, b.String())
}

func imageCat(ctx context.Context, imagePath, guest string, partN int, partSet bool) error {
	guest, err := cleanGuest(guest)
	if err != nil {
		return err
	}
	if guest == "/" {
		return fmt.Errorf("image: refusing guest path")
	}
	d, fs, part, err := openImageFS(imagePath, partN, partSet)
	if err != nil {
		return err
	}
	defer d.Close()
	defer fs.Close()
	info, err := imageEntry(fs, guest)
	if err != nil {
		return err
	}
	if info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("image: %s is not a file", guest)
	}
	if info.Size() < 0 || info.Size() > int64(imageMaxCat) {
		return fmt.Errorf("image: %s is larger than %d bytes", guest, imageMaxCat)
	}
	f, err := fs.OpenFile(guest, os.O_RDONLY)
	if err != nil {
		return fmt.Errorf("image: %w", err)
	}
	defer f.Close()
	buf := make([]byte, imageMaxCat+1)
	n, err := io.ReadFull(f, buf)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return fmt.Errorf("image: %w", err)
	}
	if n > imageMaxCat {
		return fmt.Errorf("image: %s is larger than %d bytes", guest, imageMaxCat)
	}
	event := fmt.Sprintf("IMAGE_READ path=%s op=cat part=%d entries=1 bytes=%d", imagePath, part, n)
	return emitObserved(ctx, event, string(buf[:n]))
}

func openImageFS(imagePath string, partN int, partSet bool) (*disk.Disk, filesystem.FileSystem, int, error) {
	d, err := openImage(imagePath)
	if err != nil {
		return nil, nil, 0, err
	}
	part, err := selectImagePart(d, partN, partSet)
	if err != nil {
		d.Close()
		return nil, nil, 0, err
	}
	fs, err := imageFilesystem(d, part)
	if err != nil {
		d.Close()
		if errors.Is(err, errImageHeader) {
			return nil, nil, 0, err
		}
		return nil, nil, 0, fmt.Errorf("image: %w", err)
	}
	return d, fs, part, nil
}

func selectImagePart(d *disk.Disk, partN int, partSet bool) (int, error) {
	table, _ := d.GetPartitionTable()
	usable := usablePartitions(table)
	if len(usable) > imageMaxParts {
		return 0, fmt.Errorf("image: too many partitions")
	}
	if partSet {
		if partN == 0 {
			return 0, nil
		}
		for _, up := range usable {
			if up.index == partN {
				return partN, nil
			}
		}
		return 0, fmt.Errorf("image: partition %d is not on this image", partN)
	}
	whole, kind, err := wholeDiskFS(d)
	if err != nil {
		return 0, err
	}
	if kind != "" {
		whole.Close()
		return 0, nil
	}
	if len(usable) == 1 {
		return usable[0].index, nil
	}
	if len(usable) == 0 {
		return 0, fmt.Errorf("image: not a disk image")
	}
	return 0, fmt.Errorf("image: pass --part N (%d partitions)", len(usable))
}

type imagePart struct {
	index int
	start int64
	size  int64
	uuid  string
}

func usablePartitions(table partition.Table) []imagePart {
	if table == nil {
		return nil
	}
	raw := table.GetPartitions()
	out := make([]imagePart, 0, len(raw))
	for i, p := range raw {
		if p == nil || p.GetSize() <= 0 {
			continue
		}
		out = append(out, imagePart{
			index: i + 1,
			start: p.GetStart(),
			size:  p.GetSize(),
			uuid:  p.UUID(),
		})
	}
	return out
}

var errImageHeader = errors.New("image: refusing filesystem header")

func imageFilesystem(d *disk.Disk, part int) (filesystem.FileSystem, error) {
	start := int64(0)
	if part > 0 {
		if d.Table == nil {
			return nil, fmt.Errorf("partition %d is not on this image", part)
		}
		raw := d.Table.GetPartitions()
		if part > len(raw) || raw[part-1] == nil {
			return nil, fmt.Errorf("partition %d is not on this image", part)
		}
		start = raw[part-1].GetStart()
	}
	if fatClaimTooLarge(d, start) || isoClaimTooLarge(d, start) || ext4ClaimTooLarge(d, start) || squashClaimTooLarge(d, start) {
		return nil, errImageHeader
	}
	return d.GetFilesystem(part)
}

func fatClaimTooLarge(d *disk.Disk, start int64) bool {
	sector := make([]byte, 512)
	n, err := d.Backend.ReadAt(sector, start)
	if err != nil || n < len(sector) {
		return false
	}
	if sector[510] != 0x55 || sector[511] != 0xaa {
		return false
	}
	if binary.LittleEndian.Uint16(sector[11:13]) != 512 {
		return false
	}
	if binary.LittleEndian.Uint16(sector[42:44]) != 0 {
		return false
	}
	if sector[66] != 0x28 && sector[66] != 0x29 {
		return false
	}
	sectorsPerFat := binary.LittleEndian.Uint32(sector[36:40])
	const maxFAT = 32 << 20
	if sectorsPerFat == 0 || int64(sectorsPerFat) > int64(maxFAT)/512 {
		return true
	}
	remain := d.Size - start
	return remain < int64(sectorsPerFat)*512
}

const imageMaxTable = 1 << 20

func readExact(d *disk.Disk, off int64, n int) ([]byte, bool) {
	if off < 0 || n <= 0 {
		return nil, false
	}
	buf := make([]byte, n)
	got, err := d.Backend.ReadAt(buf, off)
	if err != nil || got < n {
		return nil, false
	}
	return buf, true
}

// isoClaimTooLarge refuses a CD001 header whose path table is larger than
// imageMaxTable, or which has no terminator in the first 16 descriptors.
// diskfs allocates the path table and walks descriptors until type 255.
func isoClaimTooLarge(d *disk.Disk, start int64) bool {
	const (
		systemArea = 32 * 1024
		vdSize     = 2048
		maxVD      = 16
	)
	first, ok := readExact(d, start+systemArea, vdSize)
	if !ok || string(first[1:6]) != "CD001" {
		return false
	}
	terminated := false
	for i := 0; i < maxVD; i++ {
		desc, ok := readExact(d, start+systemArea+int64(i*vdSize), vdSize)
		if !ok {
			return true
		}
		if desc[0] == 255 {
			terminated = true
			break
		}
		if desc[0] != 1 {
			continue
		}
		le := binary.LittleEndian.Uint32(desc[132:136])
		be := binary.BigEndian.Uint32(desc[136:140])
		if le > imageMaxTable || be > imageMaxTable || le != be {
			return true
		}
	}
	return !terminated
}

// ext4ClaimTooLarge refuses a superblock whose group-descriptor table
// would exceed imageMaxTable. diskfs multiplies the descriptor size by
// the group count and allocates that many bytes. A zero blocks-per-group
// divides by zero in that count.
func ext4ClaimTooLarge(d *disk.Disk, start int64) bool {
	const superblockSize = 1024
	sb, ok := readExact(d, start+superblockSize, superblockSize)
	if !ok || binary.LittleEndian.Uint16(sb[0x38:0x3a]) != 0xef53 {
		return false
	}
	blocksPerGroup := binary.LittleEndian.Uint32(sb[0x20:0x24])
	if blocksPerGroup == 0 {
		return true
	}
	logBlock := binary.LittleEndian.Uint32(sb[0x18:0x1c])
	if logBlock > 6 {
		return true
	}
	blockCount := uint64(binary.LittleEndian.Uint32(sb[0x4:0x8]))
	if binary.LittleEndian.Uint32(sb[0x60:0x64])&0x80 != 0 {
		blockCount |= uint64(binary.LittleEndian.Uint32(sb[0x150:0x154])) << 32
	}
	if blockCount > 1<<40 {
		return true
	}
	gdSize := uint64(binary.LittleEndian.Uint16(sb[0xfe:0x100]))
	if gdSize != 0 && gdSize != 32 && gdSize != 64 {
		return true
	}
	groups := (blockCount + uint64(blocksPerGroup) - 1) / uint64(blocksPerGroup)
	return groups > 1<<20 || gdSize*groups > imageMaxTable
}

// squashClaimTooLarge refuses a squashfs 4.0 superblock whose fragment
// index would exceed imageMaxTable. Other magics and versions are left
// to the library, which rejects them before that allocation.
func squashClaimTooLarge(d *disk.Disk, start int64) bool {
	sb, ok := readExact(d, start, 96)
	if !ok || binary.LittleEndian.Uint32(sb[0:4]) != 0x73717368 {
		return false
	}
	if binary.LittleEndian.Uint16(sb[28:30]) != 4 || binary.LittleEndian.Uint16(sb[30:32]) != 0 {
		return false
	}
	fragments := binary.LittleEndian.Uint32(sb[16:20])
	blocks := uint64(fragments) / 512
	if fragments%512 != 0 {
		blocks++
	}
	return blocks > uint64(imageMaxTable)/8
}

func wholeDiskFS(d *disk.Disk) (filesystem.FileSystem, string, error) {
	fs, err := imageFilesystem(d, 0)
	if errors.Is(err, errImageHeader) {
		return nil, "", err
	}
	if err != nil {
		return nil, "", nil
	}
	return fs, fsTypeName(fs.Type()), nil
}

func fsTypeName(t filesystem.Type) string {
	switch t {
	case filesystem.TypeFat32:
		return "fat32"
	case filesystem.TypeISO9660:
		return "iso9660"
	case filesystem.TypeSquashfs:
		return "squashfs"
	case filesystem.TypeExt4:
		return "ext4"
	default:
		return "unknown"
	}
}

func readImageDir(fs filesystem.FileSystem, guest string) ([]os.FileInfo, error) {
	infos, err := fs.ReadDir(guest)
	if err != nil {
		return nil, fmt.Errorf("image: %w", err)
	}
	if len(infos) > imageMaxEntries {
		return nil, fmt.Errorf("image: directory has too many entries")
	}
	return infos, nil
}

func imageEntry(fs filesystem.FileSystem, guest string) (os.FileInfo, error) {
	infos, err := readImageDir(fs, path.Dir(guest))
	if err != nil {
		return nil, err
	}
	base := path.Base(guest)
	for _, info := range infos {
		if info.Name() == base || strings.EqualFold(info.Name(), base) {
			if err := safeImageName(info.Name()); err != nil {
				return nil, err
			}
			return info, nil
		}
	}
	return nil, fmt.Errorf("image: %s is not in the image", guest)
}

func cleanGuest(p string) (string, error) {
	if strings.ContainsRune(p, 0) || strings.ContainsAny(p, "\r\n") {
		return "", fmt.Errorf("image: refusing guest path")
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return "", fmt.Errorf("image: refusing guest path")
		}
	}
	if p == "" {
		return "/", nil
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	c := path.Clean(p)
	if !strings.HasPrefix(c, "/") || strings.Contains(c, "..") {
		return "", fmt.Errorf("image: refusing guest path")
	}
	return c, nil
}

func safeImageName(name string) error {
	if name == "" || len(name) > 255 || strings.ContainsAny(name, "/\r\n") || strings.ContainsRune(name, 0) {
		return fmt.Errorf("image: refusing entry name")
	}
	return nil
}

func imageKind(info os.FileInfo) string {
	if info.Mode()&os.ModeSymlink != 0 {
		return "symlink"
	}
	if info.IsDir() {
		return "dir"
	}
	return "file"
}

func oneLine(s string) string {
	if len(s) > 128 || strings.ContainsAny(s, "\r\n") {
		return ""
	}
	for _, r := range s {
		if r < 0x20 || r > 0x7e {
			return ""
		}
	}
	return s
}

type imageManifest struct {
	V     int                 `json:"v"`
	Iat   int64               `json:"iat"`
	Exp   int64               `json:"exp"`
	Paths []imageManifestFile `json:"paths"`
}

type imageManifestFile struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

type imageEnvelope struct {
	Payload string `json:"payload"`
	Sigs    []struct {
		Kid string `json:"kid"`
		Sig string `json:"sig"`
	} `json:"sigs"`
}

func imageVerify(ctx context.Context, args []string) error {
	var imagePath, manifestPath, keyPath string
	partN := 0
	partSet := false
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--key":
			if keyPath != "" || i+1 >= len(args) {
				return fmt.Errorf("image: --key needs one file")
			}
			i++
			keyPath = args[i]
		case "--part":
			if partSet || i+1 >= len(args) {
				return fmt.Errorf("image: --part needs one partition number")
			}
			n, err := strconv.Atoi(args[i+1])
			if err != nil || n < 0 || n > imageMaxParts {
				return fmt.Errorf("image: --part needs one partition number")
			}
			partN = n
			partSet = true
			i++
		default:
			if strings.HasPrefix(args[i], "-") {
				return fmt.Errorf("image: unknown flag %q", args[i])
			}
			switch {
			case imagePath == "":
				imagePath = args[i]
			case manifestPath == "":
				manifestPath = args[i]
			default:
				return fmt.Errorf("image: usage: %s", imageBinary{}.Usage())
			}
		}
	}
	if imagePath == "" || manifestPath == "" || keyPath == "" {
		return fmt.Errorf("image: usage: %s", imageBinary{}.Usage())
	}
	manifest, err := readImageManifest(keyPath, manifestPath)
	if err != nil {
		return err
	}
	d, fs, part, err := openImageFS(imagePath, partN, partSet)
	if err != nil {
		return err
	}
	defer d.Close()
	defer fs.Close()
	var report strings.Builder
	mismatches := 0
	for _, item := range manifest.Paths {
		digest, n, err := hashGuest(fs, item.Path)
		if err != nil || subtle.ConstantTimeCompare([]byte(digest), []byte(item.SHA256)) != 1 {
			mismatches++
			fmt.Fprintf(&report, "mismatch %s\n", item.Path)
			continue
		}
		fmt.Fprintf(&report, "ok %s bytes=%d\n", item.Path, n)
	}
	event := fmt.Sprintf("IMAGE_VERIFY path=%s part=%d checked=%d mismatch=%d", imagePath, part, len(manifest.Paths), mismatches)
	body := fmt.Sprintf("checked=%d mismatch=%d\n%s", len(manifest.Paths), mismatches, report.String())
	if err := emitObserved(ctx, event, body); err != nil {
		return err
	}
	if mismatches != 0 {
		return fmt.Errorf("image: manifest does not match")
	}
	return nil
}

func hashGuest(fs filesystem.FileSystem, guest string) (string, int, error) {
	info, err := imageEntry(fs, guest)
	if err != nil {
		return "", 0, err
	}
	if info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Size() < 0 || info.Size() > int64(imageMaxCat) {
		return "", 0, fmt.Errorf("image: %s is not a file of at most %d bytes", guest, imageMaxCat)
	}
	f, err := fs.OpenFile(guest, os.O_RDONLY)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	buf := make([]byte, imageMaxCat+1)
	n, err := io.ReadFull(f, buf)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return "", 0, err
	}
	if n > imageMaxCat {
		return "", 0, fmt.Errorf("image: %s is larger than %d bytes", guest, imageMaxCat)
	}
	sum := sha256.Sum256(buf[:n])
	return hex.EncodeToString(sum[:]), n, nil
}

func readImageManifest(keyPath, manifestPath string) (imageManifest, error) {
	keys, err := readImageKeys(keyPath)
	if err != nil {
		return imageManifest{}, err
	}
	f, err := openObserveFile(manifestPath, 1<<20)
	if err != nil {
		return imageManifest{}, fmt.Errorf("image: %w", err)
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 1<<20+1))
	if err != nil || len(raw) > 1<<20 {
		return imageManifest{}, fmt.Errorf("image: refusing manifest")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var env imageEnvelope
	if err := dec.Decode(&env); err != nil || env.Payload == "" || len(env.Sigs) == 0 {
		return imageManifest{}, fmt.Errorf("image: refusing manifest")
	}
	payload, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil || len(payload) == 0 || len(payload) > 1<<20 {
		return imageManifest{}, fmt.Errorf("image: refusing manifest")
	}
	seen := map[string]bool{}
	for _, sig := range env.Sigs {
		pub, ok := keys[sig.Kid]
		rawSig, decErr := base64.StdEncoding.DecodeString(sig.Sig)
		if !ok || sig.Kid == "" || decErr != nil || len(rawSig) != ed25519.SignatureSize || !ed25519.Verify(pub, payload, rawSig) {
			return imageManifest{}, fmt.Errorf("image: refusing manifest")
		}
		seen[sig.Kid] = true
	}
	if len(seen) == 0 {
		return imageManifest{}, fmt.Errorf("image: refusing manifest")
	}
	pdec := json.NewDecoder(bytes.NewReader(payload))
	pdec.DisallowUnknownFields()
	var manifest imageManifest
	if err := pdec.Decode(&manifest); err != nil {
		return imageManifest{}, fmt.Errorf("image: refusing manifest")
	}
	now := time.Now().Unix()
	const maxLife = int64(366 * 24 * 3600)
	if manifest.V != 1 || manifest.Exp <= now || manifest.Exp <= manifest.Iat || manifest.Exp-manifest.Iat > maxLife {
		return imageManifest{}, fmt.Errorf("image: refusing manifest")
	}
	if len(manifest.Paths) == 0 || len(manifest.Paths) > imageMaxEntries {
		return imageManifest{}, fmt.Errorf("image: refusing manifest")
	}
	seenPath := map[string]bool{}
	for i, item := range manifest.Paths {
		guest, err := cleanGuest(item.Path)
		if err != nil || guest == "/" || seenPath[guest] {
			return imageManifest{}, fmt.Errorf("image: refusing manifest")
		}
		if _, err := hex.DecodeString(item.SHA256); err != nil || len(item.SHA256) != 64 {
			return imageManifest{}, fmt.Errorf("image: refusing manifest")
		}
		seenPath[guest] = true
		manifest.Paths[i].Path = guest
		manifest.Paths[i].SHA256 = strings.ToLower(item.SHA256)
	}
	return manifest, nil
}

func readImageKeys(path string) (map[string]ed25519.PublicKey, error) {
	f, err := openObserveFile(path, 16<<10)
	if err != nil {
		return nil, fmt.Errorf("image: %w", err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.Mode().Perm()&0077 != 0 {
		return nil, fmt.Errorf("image: key file is not owner-only")
	}
	raw, err := io.ReadAll(io.LimitReader(f, 16<<10+1))
	if err != nil || len(raw) > 16<<10 {
		return nil, fmt.Errorf("image: refusing key file")
	}
	keys := map[string]ed25519.PublicKey{}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		idx := strings.Index(line, "=ed25519:")
		if idx <= 0 {
			return nil, fmt.Errorf("image: refusing key file")
		}
		kid := line[:idx]
		pub, err := base64.StdEncoding.DecodeString(line[idx+len("=ed25519:"):])
		if err != nil || kid == "" || strings.ContainsAny(kid, " \t") || len(pub) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("image: refusing key file")
		}
		if _, dup := keys[kid]; dup {
			return nil, fmt.Errorf("image: refusing key file")
		}
		keys[kid] = ed25519.PublicKey(pub)
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("image: refusing key file")
	}
	return keys, nil
}
