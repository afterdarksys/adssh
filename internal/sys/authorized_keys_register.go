// Threats: a registration that follows a symlink, writes through a
// group-writable directory, or appends to a file the listener would reject
// hands the SSH door to whoever planted that path. A certificate presented
// as a raw key, a login that does not exist, or root while root login is
// off, would widen the door past the listener's own rules. A crash between
// the temp write and the rename must leave the previous file intact. The
// private key never enters this file; callers pass only the public key.
// Two registrations at once serialize on a sibling lock file so one rename
// cannot drop the other's line. A non-zero expiry is written as
// expiry="RFC3339" and checked again when the listener accepts the login.
// Not covered: a listener that already loaded the file (it reads
// authorized_keys only at start).
package sys

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/unix"
)

const maxAuthorizedKeyFile = 1 << 20

const (
	maxAuthorizedKeyUsers = 8
	maxAuthorizedKeyName  = 64
	maxAuthorizedKeyNote  = 64
)

// AuthorizedKeyRecord is one line the listener would accept.
type AuthorizedKeyRecord struct {
	Fingerprint string
	Type        string
	Users       []string
	Authority   bool
	// Expiry is zero when the line has no expiry= option.
	Expiry time.Time
}

// RegisterAuthorizedKey appends a raw public key bound to users.
// already is true when that key is already bound to the same login set;
// the file is not rewritten and an existing expiry is left as it is.
// expiry, when non-zero, is written as expiry="RFC3339". A running
// listener does not see the change until it starts again.
func RegisterAuthorizedKey(path string, users []string, pub ssh.PublicKey, comment string, expiry time.Time) (fingerprint string, already bool, err error) {
	users, comment, err = validateAuthorizedKey(users, pub, comment)
	if err != nil {
		return "", false, err
	}
	if !expiry.IsZero() {
		expiry = expiry.UTC().Truncate(time.Second)
		if !expiry.After(time.Now()) {
			return "", false, fmt.Errorf("keys: expiry is not in the future")
		}
	}
	fingerprint = ssh.FingerprintSHA256(pub)
	line := authorizedKeyLine(users, pub, comment, expiry)

	unlock, err := lockAuthorizedKeys(path)
	if err != nil {
		return "", false, err
	}
	defer unlock()

	data, missing, err := readAuthorizedKeys(path)
	if err != nil {
		return "", false, err
	}
	if !missing {
		parsed, err := parseAuthorizedKeys(data, path)
		if err != nil {
			return "", false, fmt.Errorf("keys: %s is not a file the listener would load: %w", path, err)
		}
		switch existing, ok := parsed.userKeys[string(pub.Marshal())]; {
		case ok && sameLoginSet(existing, users):
			return fingerprint, true, nil
		case ok:
			return "", false, fmt.Errorf("keys: this key is already registered for a different login set")
		}
	}
	if len(data)+len(line) > maxAuthorizedKeyFile {
		return "", false, fmt.Errorf("keys: %s would exceed %d bytes", path, maxAuthorizedKeyFile)
	}
	next := data
	if len(next) > 0 && !bytes.HasSuffix(next, []byte("\n")) {
		next = append(next, '\n')
	}
	next = append(next, line...)
	if _, err := parseAuthorizedKeys(next, path); err != nil {
		return "", false, fmt.Errorf("keys: refusing to write a file the listener would reject: %w", err)
	}
	if err := replaceAuthorizedKeys(path, next); err != nil {
		return "", false, err
	}
	return fingerprint, false, nil
}

// ListAuthorizedKeys reports the lines the listener would accept.
// A missing file is an empty list.
func ListAuthorizedKeys(path string) ([]AuthorizedKeyRecord, error) {
	data, missing, err := readAuthorizedKeys(path)
	if err != nil {
		return nil, err
	}
	if missing {
		return nil, nil
	}
	if _, err := parseAuthorizedKeys(data, path); err != nil {
		return nil, fmt.Errorf("keys: %s is not a file the listener would load: %w", path, err)
	}
	var out []AuthorizedKeyRecord
	scanner := bytes.Split(data, []byte("\n"))
	for _, raw := range scanner {
		line := strings.TrimSpace(string(raw))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		pub, _, options, _, err := ssh.ParseAuthorizedKey([]byte(line))
		if err != nil {
			return nil, err
		}
		rec := AuthorizedKeyRecord{
			Fingerprint: ssh.FingerprintSHA256(pub),
			Type:        pub.Type(),
		}
		for _, option := range options {
			switch {
			case option == "cert-authority":
				rec.Authority = true
			case strings.HasPrefix(option, userOptionPrefix):
				names, err := parseUserOption(option)
				if err != nil {
					return nil, err
				}
				rec.Users = names
			case strings.HasPrefix(option, "expiry="):
				exp, err := parseExpiryOption(option)
				if err != nil {
					return nil, err
				}
				rec.Expiry = exp
			}
		}
		out = append(out, rec)
	}
	return out, nil
}

func validateAuthorizedKey(users []string, pub ssh.PublicKey, comment string) ([]string, string, error) {
	if pub == nil {
		return nil, "", fmt.Errorf("keys: public key is required")
	}
	if _, ok := pub.(*ssh.Certificate); ok {
		return nil, "", fmt.Errorf("keys: refusing a certificate; register the raw key, or add a cert-authority line by hand")
	}
	if len(users) == 0 {
		return nil, "", fmt.Errorf("keys: at least one --user is required")
	}
	seen := make(map[string]bool, len(users))
	names := make([]string, 0, len(users))
	for _, name := range users {
		if seen[name] {
			continue
		}
		seen[name] = true
		if name == "" || len(name) > maxAuthorizedKeyName || strings.Contains(name, ",") {
			return nil, "", fmt.Errorf("keys: login name %q is empty, too long, or contains a comma", name)
		}
		names = append(names, name)
	}
	if len(names) > maxAuthorizedKeyUsers {
		return nil, "", fmt.Errorf("keys: at most %d login names", maxAuthorizedKeyUsers)
	}
	if _, err := parseUserOption(`user="` + strings.Join(names, ",") + `"`); err != nil {
		return nil, "", fmt.Errorf("keys: %w", err)
	}
	permitRoot := sshPermitRoot()
	for _, name := range names {
		root, err := loginIsRoot(name)
		if err != nil {
			return nil, "", fmt.Errorf("keys: %s is not a local account: %w", name, err)
		}
		if root && !permitRoot {
			return nil, "", fmt.Errorf("keys: refusing to register %s while root SSH login is off", name)
		}
	}
	if comment == "" {
		comment = "adssh"
	}
	if !validKeyComment(comment) {
		return nil, "", fmt.Errorf("keys: comment must be 1–%d characters from [A-Za-z0-9._@+-]", maxAuthorizedKeyNote)
	}
	return names, comment, nil
}

func validKeyComment(s string) bool {
	if s == "" || len(s) > maxAuthorizedKeyNote {
		return false
	}
	for _, r := range s {
		switch {
		case r > unicode.MaxASCII:
			return false
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '.' || r == '_' || r == '@' || r == '+' || r == '-':
		default:
			return false
		}
	}
	return true
}

func sshPermitRoot() bool {
	// Same three values as config.isTruthy for ADSSH_SSH_PERMIT_ROOT.
	switch strings.ToLower(strings.TrimSpace(os.Getenv("ADSSH_SSH_PERMIT_ROOT"))) {
	case "1", "true", "yes":
		return true
	default:
		return false
	}
}

func authorizedKeyLine(users []string, pub ssh.PublicKey, comment string, expiry time.Time) []byte {
	opts := `user="` + strings.Join(users, ",") + `"`
	if !expiry.IsZero() {
		opts += `,expiry="` + expiry.UTC().Format(time.RFC3339) + `"`
	}
	body := strings.TrimRight(string(ssh.MarshalAuthorizedKey(pub)), "\n")
	return []byte(opts + " " + body + " " + comment + "\n")
}

func sameLoginSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	count := make(map[string]int, len(a))
	for _, name := range a {
		count[name]++
	}
	for _, name := range b {
		count[name]--
		if count[name] < 0 {
			return false
		}
	}
	return true
}

func checkKeysParent(path string) error {
	if path == "" || path == "." || strings.HasSuffix(path, string(os.PathSeparator)) {
		return fmt.Errorf("keys: authorized_keys path is required")
	}
	dir := filepath.Dir(path)
	fi, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("keys: %w", err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("keys: %s is a symlink", dir)
	}
	if !fi.IsDir() {
		return fmt.Errorf("keys: %s is not a directory", dir)
	}
	if fi.Mode().Perm()&0022 != 0 {
		return fmt.Errorf("keys: %s is writable by group or other", dir)
	}
	return nil
}

func readAuthorizedKeys(path string) ([]byte, bool, error) {
	if err := checkKeysParent(path); err != nil {
		return nil, false, err
	}
	fi, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil, true, nil
	}
	if err != nil {
		return nil, false, err
	}
	if err := checkAuthorizedKeysFile(path, fi); err != nil {
		return nil, false, err
	}
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, false, fmt.Errorf("keys: open %s: %w", path, err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, false, err
	}
	if err := checkAuthorizedKeysFile(path, st); err != nil {
		return nil, false, err
	}
	data, err := io.ReadAll(io.LimitReader(f, maxAuthorizedKeyFile+1))
	if err != nil {
		return nil, false, err
	}
	if len(data) > maxAuthorizedKeyFile {
		return nil, false, fmt.Errorf("keys: %s is larger than %d bytes", path, maxAuthorizedKeyFile)
	}
	return data, false, nil
}

func checkAuthorizedKeysFile(path string, fi os.FileInfo) error {
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("keys: %s is a symlink", path)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("keys: %s is not a regular file", path)
	}
	if fi.Mode().Perm()&0077 != 0 {
		return fmt.Errorf("keys: %s must not be readable by group or other", path)
	}
	if fi.Size() > maxAuthorizedKeyFile {
		return fmt.Errorf("keys: %s is larger than %d bytes", path, maxAuthorizedKeyFile)
	}
	return nil
}

func lockAuthorizedKeys(path string) (func(), error) {
	if err := checkKeysParent(path); err != nil {
		return nil, err
	}
	if fi, err := os.Lstat(path); err == nil {
		if err := checkAuthorizedKeysFile(path, fi); err != nil {
			return nil, err
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	lockPath := path + ".lock"
	if fi, err := os.Lstat(lockPath); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("keys: %s is a symlink", lockPath)
	}
	lf, err := os.OpenFile(lockPath, os.O_RDWR|os.O_CREATE|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, fmt.Errorf("keys: lock %s: %w", lockPath, err)
	}
	if err := lockKeysFile(lf); err != nil {
		lf.Close()
		return nil, err
	}
	st, err := lf.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
		lf.Close()
		return nil, fmt.Errorf("keys: %s must be a private regular file", lockPath)
	}
	return func() { lf.Close() }, nil
}

func lockKeysFile(f *os.File) error {
	deadline := time.Now().Add(5 * time.Second)
	for {
		err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			return nil
		}
		if err == unix.EINTR {
			continue
		}
		if err != unix.EWOULDBLOCK {
			return fmt.Errorf("keys: lock: %w", err)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("keys: authorized_keys lock held by another process")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func replaceAuthorizedKeys(path string, data []byte) error {
	dir := filepath.Dir(path)
	var nonce [4]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return fmt.Errorf("keys: %w", err)
	}
	tmp := filepath.Join(dir, "."+filepath.Base(path)+"."+hex.EncodeToString(nonce[:])+".tmp")
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return fmt.Errorf("keys: temp file: %w", err)
	}
	_, werr := f.Write(data)
	serr := f.Sync()
	cerr := f.Close()
	if werr != nil || serr != nil || cerr != nil {
		os.Remove(tmp)
		return fmt.Errorf("keys: write temp: %v", firstErr(werr, serr, cerr))
	}
	written, err := os.ReadFile(tmp)
	if err != nil || !bytes.Equal(written, data) {
		os.Remove(tmp)
		return fmt.Errorf("keys: temp file did not match the new authorized_keys")
	}
	if _, err := parseAuthorizedKeys(written, tmp); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("keys: temp file failed to parse: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("keys: replace %s: %w", path, err)
	}
	return nil
}

func firstErr(errs ...error) error {
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return fmt.Errorf("unknown write error")
}
