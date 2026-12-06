// Threats: the private key is written with O_EXCL and mode 0600 before the
// public half is registered, and it is removed if the audit or the
// registration fails. A path that already exists is left untouched. The
// audit line carries the login names, the SHA-256 fingerprint, and the
// authorized_keys path — never key bytes. Registration goes through
// sys.RegisterAuthorizedKey, which refuses symlinks, loose permissions,
// unknown accounts, root while root login is off, and a file the listener
// would reject. This command does not reload a running listener and does
// not open an SSH authenticator. Not covered: policy that allows a
// restricted session to name another local account.
package vbin

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/afterdarksys/adssh/internal/config"
	"github.com/afterdarksys/adssh/internal/sys"
	"github.com/afterdarksys/adssh/security"
	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/unix"
	"mvdan.cc/sh/v3/interp"
)

func init() { security.Register(keysBinary{}) }

type keysBinary struct{}

func (keysBinary) Name() string { return "keys" }

func (keysBinary) Description() string {
	return "Create an Ed25519 SSH login key and register it in authorized_keys"
}

func (keysBinary) Usage() string {
	return `keys generate --user NAME [--user NAME] --out PATH [--comment TEXT] [--for DURATION] [--keys PATH]
keys add --user NAME [--user NAME] --pub PATH [--for DURATION] [--keys PATH]
keys list [--keys PATH]

generate writes a new Ed25519 private key at PATH (mode 0600) and appends
the public half to authorized_keys as user="NAME",expiry="RFC3339".
--for defaults to 2160h (90 days) and cannot exceed 8784h (366 days).
add registers a public key that already exists. Adding a key that is
already bound to the same login names leaves its expiry unchanged.
A running adssh --serve reads authorized_keys only when it starts.
Set ADSSH_KEYS_REQUIRE_EXPIRY=yes to refuse a line that has no expiry.`
}

// authorizeKeyAudit records a registration. Tests replace it. A failure
// must leave authorized_keys unchanged.
var authorizeKeyAudit = func(event string) error { return security.LogEvent(event) }

func (keysBinary) Run(ctx context.Context, args []string) error {
	if len(args) < 2 {
		return fmt.Errorf("keys: usage: %s", keysBinary{}.Usage())
	}
	switch args[1] {
	case "generate":
		return keysGenerate(ctx, args[2:])
	case "add":
		return keysAdd(ctx, args[2:])
	case "list":
		return keysList(ctx, args[2:])
	default:
		return fmt.Errorf("keys: unknown command %q\nusage: %s", args[1], keysBinary{}.Usage())
	}
}

const (
	keyExpiryDefault = 90 * 24 * time.Hour
	keyExpiryMax     = 366 * 24 * time.Hour
)

type keysFlags struct {
	users   []string
	out     string
	pub     string
	comment string
	keys    string
	forDur  time.Duration
	forSet  bool
}

func parseKeysFlags(args []string) (keysFlags, error) {
	var f keysFlags
	for i := 0; i < len(args); i++ {
		opt := args[i]
		switch opt {
		case "--user", "--out", "--pub", "--comment", "--keys", "--for":
		default:
			return f, fmt.Errorf("keys: unknown option %q", opt)
		}
		if i+1 >= len(args) {
			return f, fmt.Errorf("keys: %s requires a value", opt)
		}
		i++
		switch opt {
		case "--user":
			f.users = append(f.users, args[i])
		case "--out":
			if f.out != "" {
				return f, fmt.Errorf("keys: --out given twice")
			}
			f.out = args[i]
		case "--pub":
			if f.pub != "" {
				return f, fmt.Errorf("keys: --pub given twice")
			}
			f.pub = args[i]
		case "--comment":
			if f.comment != "" {
				return f, fmt.Errorf("keys: --comment given twice")
			}
			f.comment = args[i]
		case "--keys":
			if f.keys != "" {
				return f, fmt.Errorf("keys: --keys given twice")
			}
			f.keys = args[i]
		case "--for":
			if f.forSet {
				return f, fmt.Errorf("keys: --for given twice")
			}
			dur, err := time.ParseDuration(args[i])
			if err != nil || dur <= 0 || dur > keyExpiryMax {
				return f, fmt.Errorf("keys: --for must be a positive duration no greater than 8784h")
			}
			f.forDur = dur
			f.forSet = true
		}
	}
	return f, nil
}

func keysPath(flag string) (string, error) {
	if flag != "" {
		return flag, nil
	}
	path := config.LoadFromEnv().AuthorizedKeysPath
	if path == "" {
		return "", fmt.Errorf("keys: authorized_keys path is empty")
	}
	return path, nil
}

func keysGenerate(ctx context.Context, args []string) error {
	f, err := parseKeysFlags(args)
	if err != nil {
		return err
	}
	if len(f.users) == 0 {
		return fmt.Errorf("keys: --user is required")
	}
	if f.out == "" {
		return fmt.Errorf("keys: --out is required")
	}
	if f.pub != "" {
		return fmt.Errorf("keys: generate does not take --pub")
	}
	path, err := keysPath(f.keys)
	if err != nil {
		return err
	}
	comment := f.comment
	if comment == "" {
		comment = "adssh"
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("keys: generate: %w", err)
	}
	sshPub, err := ssh.NewPublicKey(priv.Public())
	if err != nil {
		return fmt.Errorf("keys: public key: %w", err)
	}
	block, err := ssh.MarshalPrivateKey(priv, comment)
	if err != nil {
		return fmt.Errorf("keys: marshal private key: %w", err)
	}
	pemBytes := pem.EncodeToMemory(block)
	if err := writeNewFile(f.out, pemBytes, 0600); err != nil {
		return err
	}
	fp, already, err := auditAndRegister(f.users, sshPub, comment, path, keyExpiry(f))
	if err != nil {
		os.Remove(f.out)
		return err
	}
	pubPath := f.out + ".pub"
	pubLine := strings.TrimRight(string(ssh.MarshalAuthorizedKey(sshPub)), "\n") + " " + comment + "\n"
	if err := writeNewFile(pubPath, []byte(pubLine), 0644); err != nil {
		return fmt.Errorf("keys: private key %s was registered (%s) but the public file was not written: %w", f.out, fp, err)
	}
	return writeKeysResult(ctx, fp, f.users, path, f.out, already)
}

func keysAdd(ctx context.Context, args []string) error {
	f, err := parseKeysFlags(args)
	if err != nil {
		return err
	}
	if len(f.users) == 0 {
		return fmt.Errorf("keys: --user is required")
	}
	if f.pub == "" {
		return fmt.Errorf("keys: --pub is required")
	}
	if f.out != "" || f.comment != "" {
		return fmt.Errorf("keys: add takes --user, --pub, --for, and --keys")
	}
	path, err := keysPath(f.keys)
	if err != nil {
		return err
	}
	pub, err := readOnePublicKey(f.pub)
	if err != nil {
		return err
	}
	fp, already, err := auditAndRegister(f.users, pub, "adssh", path, keyExpiry(f))
	if err != nil {
		return err
	}
	return writeKeysResult(ctx, fp, f.users, path, "", already)
}

func keysList(ctx context.Context, args []string) error {
	f, err := parseKeysFlags(args)
	if err != nil {
		return err
	}
	if len(f.users) != 0 || f.out != "" || f.pub != "" || f.comment != "" || f.forSet {
		return fmt.Errorf("keys: list takes only --keys")
	}
	path, err := keysPath(f.keys)
	if err != nil {
		return err
	}
	recs, err := sys.ListAuthorizedKeys(path)
	if err != nil {
		return err
	}
	out := commandStdout(ctx)
	if len(recs) == 0 {
		fmt.Fprintf(out, "no keys in %s\n", path)
		return nil
	}
	for _, rec := range recs {
		if rec.Authority {
			fmt.Fprintf(out, "%s %s cert-authority\n", rec.Fingerprint, rec.Type)
			continue
		}
		expires := "none"
		if !rec.Expiry.IsZero() {
			expires = rec.Expiry.UTC().Format(time.RFC3339)
		}
		fmt.Fprintf(out, "%s %s %s expires=%s\n", rec.Fingerprint, rec.Type, strings.Join(rec.Users, ","), expires)
	}
	return nil
}

func keyExpiry(f keysFlags) time.Time {
	dur := keyExpiryDefault
	if f.forSet {
		dur = f.forDur
	}
	return time.Now().UTC().Add(dur).Truncate(time.Second)
}

func auditAndRegister(users []string, pub ssh.PublicKey, comment, path string, expiry time.Time) (string, bool, error) {
	fp := ssh.FingerprintSHA256(pub)
	event := fmt.Sprintf("KEYS_REGISTER user=%s fp=%s path=%s expiry=%s", strings.Join(users, ","), fp, path, expiry.UTC().Format(time.RFC3339))
	if err := authorizeKeyAudit(event); err != nil {
		return "", false, fmt.Errorf("keys: audit: %w", err)
	}
	got, already, err := sys.RegisterAuthorizedKey(path, users, pub, comment, expiry)
	if err != nil {
		return "", false, err
	}
	if got != fp {
		return "", false, fmt.Errorf("keys: fingerprint mismatch")
	}
	return fp, already, nil
}

func writeKeysResult(ctx context.Context, fp string, users []string, path, private string, already bool) error {
	out := commandStdout(ctx)
	verb := "registered"
	if already {
		verb = "already registered"
	}
	fmt.Fprintf(out, "%s %s for %s in %s\n", verb, fp, strings.Join(users, ","), path)
	if private != "" && !already {
		fmt.Fprintf(out, "private key %s\n", private)
	}
	fmt.Fprintf(out, "restart adssh --serve to load authorized_keys\n")
	return nil
}

func readOnePublicKey(path string) (ssh.PublicKey, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, fmt.Errorf("keys: open %s: %w", path, err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if st.Mode()&os.ModeSymlink != 0 || !st.Mode().IsRegular() {
		return nil, fmt.Errorf("keys: %s is not a regular file", path)
	}
	if st.Size() > 16<<10 {
		return nil, fmt.Errorf("keys: %s is too large to be one public key", path)
	}
	data, err := io.ReadAll(io.LimitReader(f, 16<<10+1))
	if err != nil {
		return nil, err
	}
	if bytes.Contains(data, []byte("PRIVATE KEY")) {
		return nil, fmt.Errorf("keys: %s looks like a private key", path)
	}
	pub, _, _, rest, err := ssh.ParseAuthorizedKey(data)
	if err != nil {
		return nil, fmt.Errorf("keys: parse %s: %w", path, err)
	}
	if strings.TrimSpace(string(rest)) != "" {
		return nil, fmt.Errorf("keys: %s contains more than one key", path)
	}
	if _, ok := pub.(*ssh.Certificate); ok {
		return nil, fmt.Errorf("keys: %s is a certificate", path)
	}
	return pub, nil
}

func writeNewFile(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW, mode)
	if err != nil {
		if os.IsExist(err) {
			return fmt.Errorf("keys: %s already exists", path)
		}
		return fmt.Errorf("keys: create %s: %w", path, err)
	}
	_, werr := f.Write(data)
	serr := f.Sync()
	cerr := f.Close()
	if werr != nil || serr != nil || cerr != nil {
		os.Remove(path)
		return fmt.Errorf("keys: write %s: %v", path, firstKeysErr(werr, serr, cerr))
	}
	st, err := os.Lstat(path)
	if err != nil || st.Mode()&os.ModeSymlink != 0 || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 && mode == 0600 {
		os.Remove(path)
		return fmt.Errorf("keys: %s was not a private regular file after write", path)
	}
	return nil
}

func firstKeysErr(errs ...error) error {
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return fmt.Errorf("unknown write error")
}

func commandStdout(ctx context.Context) io.Writer {
	hc := interp.HandlerCtx(ctx)
	if hc.Stdout == nil {
		return io.Discard
	}
	return hc.Stdout
}
