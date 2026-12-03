//go:build ee

// Threats: a host profile is signed. One signature may change the user list.
// A change to policy_hash or admin_keys_hash needs two distinct signers when
// a profile is already installed. An unsigned overlay can only narrow, and
// it cannot change hashes or the host id. A bad signature, a symlink, a mode
// other than owner-only, or an empty ADSSH_HOST_ID on commit or rollback is
// profile_rejected. chmod failure is returned as-is and does not restore the
// previous profile. Agents cannot run host. Recovery and quarantine refuse
// commit and rollback.
// host drift compares the signed listeners, packages, sysctls, and units
// with files it opens read-only. A missing observation root is unset. A
// mismatch is printed. The profile is not rewritten, and drift does not
// run systemctl or a package manager.
// Non-goals: host does not start sshd and does not treat a lease id as
// authorization. Widening is not an emergency allow-all.

package security

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/afterdarksys/adssh/internal/safefile"
	"golang.org/x/sys/unix"
)

type hostProfile struct {
	V             int      `json:"v"`
	Host          string   `json:"host"`
	Users         []string `json:"users"`
	Listeners     []string `json:"listeners"`
	Packages      []string `json:"packages"`
	Sysctls       []string `json:"sysctls"`
	Units         []string `json:"units"`
	PolicyHash    string   `json:"policy_hash"`
	AdminKeysHash string   `json:"admin_keys_hash"`
}

var (
	errProfileRejected = errors.New("host: profile_rejected")
	errProfileWiden    = errors.New("host: profile_widen")
	hostChmod          = os.Chmod
)

// chmodError is the chmod failure from writePrivate. It is a value so
// errors.As can match it. The installed path is already removed.
type chmodError struct{ err error }

func (e chmodError) Error() string {
	if e.err == nil {
		return "chmod"
	}
	return e.err.Error()
}

func (e chmodError) Unwrap() error { return e.err }

type hostBinary struct{}

func (hostBinary) Name() string        { return "host" }
func (hostBinary) Description() string { return "Signed host profile" }
func (hostBinary) Usage() string {
	return "host: usage: host <drift|status|verify|commit|rollback> [FILE]"
}

func (hostBinary) Run(ctx context.Context, args []string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if helpArgs(args) {
		return writeOut(ctx, hostBinary{}.Usage())
	}
	sub, file, err := parseHost(args)
	if err != nil {
		return err
	}
	sid, sess, err := requireSession(ctx, "host")
	if err != nil {
		return err
	}
	if sess.ManagedAgent() != nil {
		return errors.New("host: agents cannot run host")
	}
	if (inRecover(ctx) || quarantineActive()) && (sub == "commit" || sub == "rollback") {
		return errors.New("host: refused")
	}
	switch sub {
	case "drift", "status":
		return hostDrift(ctx, sid, sub)
	case "verify":
		return hostVerify(ctx, sid)
	case "commit":
		return hostCommit(ctx, sid, file)
	case "rollback":
		return hostRollback(ctx, sid)
	default:
		return errors.New(hostBinary{}.Usage())
	}
}

func parseHost(args []string) (sub, file string, err error) {
	usage := errors.New("host: usage: host <drift|status|verify|commit|rollback> [FILE]")
	if len(args) < 2 {
		return "", "", usage
	}
	switch args[1] {
	case "drift", "status", "verify", "rollback":
		if len(args) != 2 {
			return "", "", usage
		}
		return args[1], "", nil
	case "commit":
		if len(args) != 3 || args[2] == "" {
			return "", "", usage
		}
		return "commit", args[2], nil
	default:
		return "", "", usage
	}
}

func hostCommit(ctx context.Context, sid, file string) error {
	if os.Getenv("ADSSH_HOST_ID") == "" {
		return errProfileRejected
	}
	instPath := hostProfilePath()
	if instPath == "" {
		return errProfileRejected
	}
	raw, err := readCandidate(file)
	if err != nil {
		return errProfileRejected
	}
	p, kids, signed, err := parseCandidate(raw)
	if err != nil {
		return err
	}
	if err := checkHostID(p.Host, true); err != nil {
		return err
	}
	_, lerr := os.Lstat(instPath)
	exists := lerr == nil
	if lerr != nil && !os.IsNotExist(lerr) {
		return errProfileRejected
	}
	var installed hostProfile
	if exists {
		if hostPrevPath() == "" {
			return errProfileRejected
		}
		installed, err = readInstalledSigned()
		if err != nil {
			return err
		}
		if p.Host != installed.Host {
			return errProfileRejected
		}
	}
	if !signed {
		return commitNarrow(ctx, sid, file, raw, p, installed, exists)
	}
	if needsTwo(installed, p, exists) && len(kids) < 2 {
		return errProfileWiden
	}
	eng := engineFromContext(ctx)
	if err := eng.AuthorizeCommand([]string{"host", "commit", file}, sid); err != nil {
		return err
	}
	if err := eng.LogEvent(profileLog("HOST_PROFILE", p)); err != nil {
		return fmt.Errorf("adssh: audit log failed: %w", err)
	}
	if exists {
		if err := os.Rename(instPath, hostPrevPath()); err != nil {
			return errProfileRejected
		}
	}
	return mapHostWrite(writePrivate(instPath, raw))
}

func commitNarrow(ctx context.Context, sid, file string, raw []byte, overlay, installed hostProfile, exists bool) error {
	if !exists {
		return errProfileWiden
	}
	if overlay.Host != installed.Host {
		return errProfileRejected
	}
	if !narrowOf(overlay, installed) {
		return errProfileWiden
	}
	eng := engineFromContext(ctx)
	if err := eng.AuthorizeCommand([]string{"host", "commit", file}, sid); err != nil {
		return err
	}
	if err := eng.LogEvent(profileLog("HOST_PROFILE_NARROW", overlay)); err != nil {
		return fmt.Errorf("adssh: audit log failed: %w", err)
	}
	narrow := hostNarrowPath()
	if narrow == "" {
		return errProfileRejected
	}
	return mapHostWrite(writePrivate(narrow, raw))
}

func hostDrift(ctx context.Context, sid, sub string) error {
	body, err := readOwnerOnly(hostProfilePath(), envelopeBytesMax)
	if err != nil {
		if os.IsNotExist(err) {
			return driftMissing()
		}
		return errProfileRejected
	}
	if !looksSigned(body) {
		return errProfileRejected
	}
	keys, err := loadEd25519Keys(hostKeysPath())
	if err != nil {
		return errProfileRejected
	}
	p, _, err := parseSigned(body, keys)
	if err != nil {
		return errProfileRejected
	}
	if err := checkHostID(p.Host, false); err != nil {
		return err
	}
	p, err = applyNarrow(p)
	if err != nil {
		return err
	}
	eng := engineFromContext(ctx)
	if err := eng.AuthorizeCommand([]string{"host", sub}, sid); err != nil {
		return err
	}
	if err := eng.LogEvent(profileLog("HOST_PROFILE", p)); err != nil {
		return fmt.Errorf("adssh: audit log failed: %w", err)
	}
	text := formatProfile(p)
	if sub == "drift" {
		text += hostLiveDrift(p)
	}
	return writeOut(ctx, text)
}

// hostLiveDrift compares SHA-256 of the files named by ADSSH_POLICY and
// ADSSH_ADMIN_KEYS with the signed profile. An unset variable is reported
// and is not read. A symlink or an unreadable file is match=false.
// It also compares the signed listeners, packages, sysctls, and units
// with the observation roots. An absent root is unset. Nothing is written.
func hostLiveDrift(p hostProfile) string {
	return "policy_live=" + liveFileHash(os.Getenv("ADSSH_POLICY"), p.PolicyHash) + "\n" +
		"adminkeys_live=" + liveFileHash(os.Getenv("ADSSH_ADMIN_KEYS"), p.AdminKeysHash) + "\n" +
		liveList("listeners", p.Listeners, observeListeners()) +
		liveList("packages", p.Packages, observePackages()) +
		liveList("sysctls", p.Sysctls, observeSysctls(p.Sysctls)) +
		liveList("units", p.Units, observeUnits())
}

// hostObserve is the read-only roots drift uses. Tests point it at fixtures.
type hostObserveRoots struct {
	procNet string
	procSys string
	dpkg    string
	apk     string
	units   []string
}

var hostObserve = hostObserveRoots{
	procNet: "/proc/net",
	procSys: "/proc/sys",
	dpkg:    "/var/lib/dpkg/status",
	apk:     "/lib/apk/db/installed",
	units: []string{
		"/etc/systemd/system",
		"/usr/lib/systemd/system",
		"/lib/systemd/system",
	},
}

type observedSet struct {
	ok         bool
	unreadable bool
	names      []string
}

func liveList(label string, want []string, got observedSet) string {
	if got.unreadable {
		return label + "_live=unreadable\n"
	}
	if !got.ok {
		return label + "_live=unset\n"
	}
	have := make(map[string]struct{}, len(got.names))
	for _, n := range got.names {
		have[n] = struct{}{}
	}
	seen := make(map[string]struct{}, len(want))
	var missing, extra []string
	for _, w := range want {
		seen[w] = struct{}{}
		if _, ok := have[w]; !ok {
			missing = append(missing, w)
		}
	}
	for n := range have {
		if _, ok := seen[n]; !ok {
			extra = append(extra, n)
		}
	}
	sort.Strings(missing)
	sort.Strings(extra)
	if len(missing) == 0 && len(extra) == 0 {
		return label + "_live=match=true\n"
	}
	var b strings.Builder
	b.WriteString(label + "_live=")
	if len(missing) > 0 {
		b.WriteString("missing=")
		b.WriteString(capJoin(missing))
	}
	if len(extra) > 0 {
		if len(missing) > 0 {
			b.WriteByte(' ')
		}
		b.WriteString("extra=")
		b.WriteString(capJoin(extra))
	}
	b.WriteByte('\n')
	return b.String()
}

func capJoin(names []string) string {
	const max = 16
	if len(names) <= max {
		return strings.Join(names, ",")
	}
	return strings.Join(names[:max], ",") + ",+" + strconv.Itoa(len(names)-max)
}

func observeListeners() observedSet {
	var names []string
	found := false
	for _, name := range []string{"tcp", "tcp6"} {
		path := filepath.Join(hostObserve.procNet, name)
		raw, st, err := readObserve(path, 8<<20)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil || st == nil {
			return observedSet{unreadable: true}
		}
		found = true
		sc := bufio.NewScanner(bytes.NewReader(raw))
		sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
		first := true
		n := 0
		for sc.Scan() {
			if first {
				first = false
				continue
			}
			n++
			if n > 4096 {
				return observedSet{unreadable: true}
			}
			fields := strings.Fields(sc.Text())
			if len(fields) < 4 || fields[3] != "0A" {
				continue
			}
			addr, ok := procListenToken(fields[1])
			if ok && validToken(addr) {
				names = append(names, addr)
			}
		}
		if sc.Err() != nil {
			return observedSet{unreadable: true}
		}
	}
	if !found {
		return observedSet{}
	}
	return observedSet{ok: true, names: names}
}

func procListenToken(hexaddr string) (string, bool) {
	parts := strings.Split(hexaddr, ":")
	if len(parts) != 2 {
		return "", false
	}
	port, err := strconv.ParseUint(parts[1], 16, 16)
	if err != nil {
		return "", false
	}
	switch len(parts[0]) {
	case 8:
		v, err := strconv.ParseUint(parts[0], 16, 32)
		if err != nil {
			return "", false
		}
		ip := net.IPv4(byte(v), byte(v>>8), byte(v>>16), byte(v>>24))
		return ip.String() + ":" + strconv.FormatUint(port, 10), true
	case 32:
		b, err := hex.DecodeString(parts[0])
		if err != nil || len(b) != 16 {
			return "", false
		}
		for i := 0; i < 16; i += 4 {
			b[i], b[i+1], b[i+2], b[i+3] = b[i+3], b[i+2], b[i+1], b[i]
		}
		return "[" + net.IP(b).String() + "]:" + strconv.FormatUint(port, 10), true
	default:
		return "", false
	}
}

func observePackages() observedSet {
	if raw, _, err := readObserve(hostObserve.dpkg, 8<<20); err == nil {
		return packageNames(raw, "Package: ")
	} else if !os.IsNotExist(err) {
		return observedSet{unreadable: true}
	}
	if raw, _, err := readObserve(hostObserve.apk, 8<<20); err == nil {
		return packageNames(raw, "P:")
	} else if !os.IsNotExist(err) {
		return observedSet{unreadable: true}
	}
	return observedSet{}
}

func packageNames(raw []byte, prefix string) observedSet {
	var names []string
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, prefix) {
			continue
		}
		name := strings.TrimSpace(line[len(prefix):])
		if !validToken(name) {
			continue
		}
		names = append(names, name)
		if len(names) > 100000 {
			return observedSet{unreadable: true}
		}
	}
	if sc.Err() != nil {
		return observedSet{unreadable: true}
	}
	return observedSet{ok: true, names: names}
}

func observeSysctls(want []string) observedSet {
	st, err := os.Lstat(hostObserve.procSys)
	if err != nil {
		if os.IsNotExist(err) {
			return observedSet{}
		}
		return observedSet{unreadable: true}
	}
	if !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
		return observedSet{unreadable: true}
	}
	var names []string
	for _, key := range want {
		if !sysctlKeyOK(key) {
			continue
		}
		full := filepath.Join(hostObserve.procSys, strings.ReplaceAll(key, ".", string(os.PathSeparator)))
		rel, err := filepath.Rel(hostObserve.procSys, full)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
			continue
		}
		info, err := os.Lstat(full)
		if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			continue
		}
		names = append(names, key)
	}
	return observedSet{ok: true, names: names}
}

func sysctlKeyOK(key string) bool {
	if !validToken(key) || strings.Contains(key, "/") || strings.Contains(key, "..") {
		return false
	}
	if strings.HasPrefix(key, ".") || strings.HasSuffix(key, ".") || strings.Contains(key, "..") {
		return false
	}
	return true
}

func observeUnits() observedSet {
	var dirs []string
	for _, dir := range hostObserve.units {
		st, err := os.Lstat(dir)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return observedSet{unreadable: true}
		}
		if !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
			return observedSet{unreadable: true}
		}
		dirs = append(dirs, dir)
	}
	if len(dirs) == 0 {
		return observedSet{}
	}
	seen := map[string]struct{}{}
	var names []string
	for _, dir := range dirs {
		ents, err := os.ReadDir(dir)
		if err != nil {
			return observedSet{unreadable: true}
		}
		if len(ents) > 4096 {
			return observedSet{unreadable: true}
		}
		for _, e := range ents {
			name := e.Name()
			if name != filepath.Base(name) || strings.Contains(name, "..") || !validToken(name) {
				continue
			}
			if e.IsDir() {
				continue
			}
			if _, ok := seen[name]; ok {
				continue
			}
			seen[name] = struct{}{}
			names = append(names, name)
		}
	}
	return observedSet{ok: true, names: names}
}

func readObserve(path string, max int64) ([]byte, os.FileInfo, error) {
	if path == "" {
		return nil, nil, os.ErrNotExist
	}
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	if !st.Mode().IsRegular() || st.Size() < 0 || st.Size() > max {
		return nil, st, errors.New("host: unreadable observation")
	}
	raw, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil || int64(len(raw)) > max {
		return nil, st, errors.New("host: unreadable observation")
	}
	return raw, st, nil
}

func liveFileHash(path, want string) string {
	if path == "" {
		return "unset"
	}
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return "unreadable match=false"
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() < 0 || st.Size() > 8<<20 {
		return "unreadable match=false"
	}
	raw, err := io.ReadAll(io.LimitReader(f, 8<<20+1))
	if err != nil || len(raw) > 8<<20 {
		return "unreadable match=false"
	}
	sum := sha256.Sum256(raw)
	got := hex.EncodeToString(sum[:])
	match := "false"
	if len(got) == len(want) && subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1 {
		match = "true"
	}
	return got + " match=" + match
}

func driftMissing() error {
	path := hostNarrowPath()
	if path == "" {
		return errProfileRejected
	}
	body, err := readCandidate(path)
	if err != nil {
		return errProfileRejected
	}
	if looksSigned(body) {
		return errProfileRejected
	}
	if _, err := parseUnsigned(body); err != nil {
		return err
	}
	return errProfileWiden
}

func hostVerify(ctx context.Context, sid string) error {
	body, err := readOwnerOnly(hostProfilePath(), envelopeBytesMax)
	if err != nil {
		return errProfileRejected
	}
	if !looksSigned(body) {
		return errProfileRejected
	}
	keys, err := loadEd25519Keys(hostKeysPath())
	if err != nil {
		return errProfileRejected
	}
	p, _, err := parseSigned(body, keys)
	if err != nil {
		return errProfileRejected
	}
	if err := checkHostID(p.Host, false); err != nil {
		return err
	}
	eng := engineFromContext(ctx)
	if err := eng.AuthorizeCommand([]string{"host", "verify"}, sid); err != nil {
		return err
	}
	if err := eng.LogEvent(profileLog("HOST_PROFILE", p)); err != nil {
		return fmt.Errorf("adssh: audit log failed: %w", err)
	}
	return writeOut(ctx, formatProfile(p)+"host: verified\n")
}

func hostRollback(ctx context.Context, sid string) error {
	if os.Getenv("ADSSH_HOST_ID") == "" {
		return errProfileRejected
	}
	instPath := hostProfilePath()
	if instPath == "" {
		return errProfileRejected
	}
	body, err := readOwnerOnly(hostPrevPath(), envelopeBytesMax)
	if err != nil {
		return errProfileRejected
	}
	if !looksSigned(body) {
		return errProfileRejected
	}
	keys, err := loadEd25519Keys(hostKeysPath())
	if err != nil {
		return errProfileRejected
	}
	p, _, err := parseSigned(body, keys)
	if err != nil {
		return errProfileRejected
	}
	if err := checkHostID(p.Host, true); err != nil {
		return err
	}
	eng := engineFromContext(ctx)
	if err := eng.AuthorizeCommand([]string{"host", "rollback"}, sid); err != nil {
		return err
	}
	if err := eng.LogEvent(profileLog("HOST_PROFILE", p)); err != nil {
		return fmt.Errorf("adssh: audit log failed: %w", err)
	}
	return mapHostWrite(writePrivate(instPath, body))
}

func parseCandidate(raw []byte) (hostProfile, []string, bool, error) {
	if looksSigned(raw) {
		keys, err := loadEd25519Keys(hostKeysPath())
		if err != nil {
			return hostProfile{}, nil, true, errProfileRejected
		}
		p, kids, err := parseSigned(raw, keys)
		if err != nil {
			return hostProfile{}, nil, true, errProfileRejected
		}
		return p, kids, true, nil
	}
	p, err := parseUnsigned(raw)
	if err != nil {
		return hostProfile{}, nil, false, err
	}
	return p, nil, false, nil
}

func parseSigned(body []byte, keys map[string]ed25519.PublicKey) (hostProfile, []string, error) {
	payload, kids, err := verifySignedPayload(body, keys, 1)
	if err != nil {
		return hostProfile{}, nil, errProfileRejected
	}
	p, err := decodeProfile(payload)
	if err != nil {
		return hostProfile{}, nil, errProfileRejected
	}
	return p, kids, nil
}

func parseUnsigned(body []byte) (hostProfile, error) {
	p, err := decodeProfile(body)
	if err != nil {
		if strings.Contains(err.Error(), "unknown field") {
			return hostProfile{}, errProfileWiden
		}
		return hostProfile{}, errProfileRejected
	}
	return p, nil
}

func decodeProfile(body []byte) (hostProfile, error) {
	var p hostProfile
	if err := unmarshalStrict(body, &p); err != nil {
		return hostProfile{}, err
	}
	if err := validateProfile(p); err != nil {
		return hostProfile{}, err
	}
	return p, nil
}

func validateProfile(p hostProfile) error {
	if p.V != 1 || !validToken(p.Host) {
		return errors.New("profile rejected")
	}
	if !hashPattern.MatchString(p.PolicyHash) || !hashPattern.MatchString(p.AdminKeysHash) {
		return errors.New("profile rejected")
	}
	for _, list := range [][]string{p.Users, p.Listeners, p.Packages, p.Sysctls, p.Units} {
		if err := validList(list); err != nil {
			return err
		}
	}
	return nil
}

func validToken(s string) bool {
	if s == "" || strings.ContainsAny(s, ", \n\x00=") {
		return false
	}
	return true
}

func validList(items []string) error {
	seen := make(map[string]struct{}, len(items))
	for _, item := range items {
		if !validToken(item) {
			return errors.New("profile rejected")
		}
		if _, ok := seen[item]; ok {
			return errors.New("profile rejected")
		}
		seen[item] = struct{}{}
	}
	return nil
}

func looksSigned(body []byte) bool {
	text := string(body)
	if strings.Contains(text, " ") || strings.Contains(text, "\n") || strings.Contains(text, "{") {
		var env signedEnvelope
		if err := unmarshalStrict(body, &env); err != nil {
			return false
		}
		return env.Payload != "" && len(env.Sigs) > 0
	}
	parts := strings.Split(text, ".")
	return len(parts) == 3 && parts[0] != "" && parts[1] != "" && parts[2] != ""
}

func checkHostID(host string, require bool) error {
	if host == "" {
		return errProfileRejected
	}
	env := os.Getenv("ADSSH_HOST_ID")
	if require {
		if env == "" || env != host {
			return errProfileRejected
		}
		return nil
	}
	if env != "" && env != host {
		return errProfileRejected
	}
	return nil
}

func needsTwo(installed, candidate hostProfile, exists bool) bool {
	if !exists {
		return false
	}
	return installed.PolicyHash != candidate.PolicyHash || installed.AdminKeysHash != candidate.AdminKeysHash
}

func subset(overlay, installed []string) bool {
	have := make(map[string]struct{}, len(installed))
	for _, item := range installed {
		have[item] = struct{}{}
	}
	for _, item := range overlay {
		if _, ok := have[item]; !ok {
			return false
		}
	}
	return true
}

func narrowOf(overlay, installed hostProfile) bool {
	if overlay.PolicyHash != installed.PolicyHash || overlay.AdminKeysHash != installed.AdminKeysHash {
		return false
	}
	return subset(overlay.Users, installed.Users) &&
		subset(overlay.Listeners, installed.Listeners) &&
		subset(overlay.Packages, installed.Packages) &&
		subset(overlay.Sysctls, installed.Sysctls) &&
		subset(overlay.Units, installed.Units)
}

func formatProfile(p hostProfile) string {
	return fmt.Sprintf("host=%s\nusers=%s\nlisteners=%s\npackages=%s\nsysctls=%s\nunits=%s\npolicy=%s\nadminkeys=%s\n",
		p.Host,
		strings.Join(p.Users, ","),
		strings.Join(p.Listeners, ","),
		strings.Join(p.Packages, ","),
		strings.Join(p.Sysctls, ","),
		strings.Join(p.Units, ","),
		p.PolicyHash,
		p.AdminKeysHash,
	)
}

func profileLog(prefix string, p hostProfile) string {
	return fmt.Sprintf("%s host=%s users=%s units=%s policy=%s adminkeys=%s",
		prefix, p.Host, strings.Join(p.Users, ","), strings.Join(p.Units, ","), p.PolicyHash, p.AdminKeysHash)
}

func hostProfilePath() string { return os.Getenv("ADSSH_HOST_PROFILE") }

func hostPrevPath() string { return os.Getenv("ADSSH_HOST_PROFILE_PREV") }

func hostKeysPath() string { return os.Getenv("ADSSH_HOST_PROFILE_KEYS") }

func hostNarrowPath() string {
	if v := os.Getenv("ADSSH_HOST_PROFILE_NARROW"); v != "" {
		return v
	}
	base := hostProfilePath()
	if base == "" {
		return ""
	}
	return base + ".narrow"
}

func readOwnerOnly(path string, max int64) ([]byte, error) {
	f, info, err := safefile.Open(nil, path)
	if err != nil {
		return nil, err
	}
	body, rerr := func() ([]byte, error) {
		if info.Mode().Perm()&0077 != 0 {
			return nil, errors.New("file is not owner-only")
		}
		return safefile.ReadAll(f, info, max)
	}()
	cerr := f.Close()
	if rerr != nil {
		if rerr.Error() == "file is not owner-only" && cerr != nil {
			return nil, fmt.Errorf("file is not owner-only: %w", cerr)
		}
		return nil, rerr
	}
	if cerr != nil {
		return nil, cerr
	}
	return body, nil
}

func readCandidate(path string) ([]byte, error) {
	f, info, err := safefile.Open(nil, path)
	if err != nil {
		return nil, err
	}
	body, rerr := safefile.ReadAll(f, info, envelopeBytesMax)
	cerr := f.Close()
	if rerr != nil {
		return nil, rerr
	}
	if cerr != nil {
		return nil, cerr
	}
	return body, nil
}

func writePrivate(path string, raw []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".host-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(raw); err != nil {
		cerr := tmp.Close()
		rerr := os.Remove(tmpName)
		return errors.Join(err, cerr, rerr)
	}
	if err := tmp.Close(); err != nil {
		return errors.Join(err, os.Remove(tmpName))
	}
	if err := os.Rename(tmpName, path); err != nil {
		return errors.Join(err, os.Remove(tmpName))
	}
	if err := hostChmod(path, 0o600); err != nil {
		rerr := os.Remove(path)
		if rerr != nil {
			return errors.Join(chmodError{err: err}, rerr)
		}
		return chmodError{err: err}
	}
	return nil
}

func mapHostWrite(err error) error {
	if err == nil {
		return nil
	}
	var ce chmodError
	if errors.As(err, &ce) {
		return err
	}
	return errProfileRejected
}

func readInstalledSigned() (hostProfile, error) {
	body, err := readOwnerOnly(hostProfilePath(), envelopeBytesMax)
	if err != nil {
		if os.IsNotExist(err) {
			return hostProfile{}, errProfileWiden
		}
		return hostProfile{}, errProfileRejected
	}
	if !looksSigned(body) {
		return hostProfile{}, errProfileRejected
	}
	keys, err := loadEd25519Keys(hostKeysPath())
	if err != nil {
		return hostProfile{}, errProfileRejected
	}
	p, _, err := parseSigned(body, keys)
	if err != nil {
		return hostProfile{}, errProfileRejected
	}
	return p, nil
}

func applyNarrow(installed hostProfile) (hostProfile, error) {
	path := hostNarrowPath()
	if path == "" {
		return installed, nil
	}
	body, err := readCandidate(path)
	if err != nil {
		if os.IsNotExist(err) {
			return installed, nil
		}
		return hostProfile{}, errProfileRejected
	}
	if looksSigned(body) {
		return hostProfile{}, errProfileRejected
	}
	overlay, err := parseUnsigned(body)
	if err != nil {
		return hostProfile{}, errProfileRejected
	}
	if overlay.Host != installed.Host || !narrowOf(overlay, installed) {
		return hostProfile{}, errProfileRejected
	}
	return overlay, nil
}

func init() {
	Register(hostBinary{})
}
