package sys

import (
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func testLoginName(t *testing.T) string {
	t.Helper()
	u, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	if u.Username == "" || u.Username == "root" {
		t.Fatal("registration tests need a non-root local account")
	}
	return u.Username
}

func testEd25519(t *testing.T) ssh.PublicKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(priv.Public())
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

func TestRegisterAuthorizedKeyRoundTrip(t *testing.T) {
	t.Setenv("ADSSH_SSH_PERMIT_ROOT", "")
	name := testLoginName(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "authorized_keys")
	pub := testEd25519(t)

	fp, already, err := RegisterAuthorizedKey(path, []string{name}, pub, "", time.Time{})
	if err != nil || already || fp != ssh.FingerprintSHA256(pub) {
		t.Fatalf("register: fp=%s already=%v err=%v", fp, already, err)
	}
	loaded, err := loadAuthorizedKeys(path)
	if err != nil {
		t.Fatal(err)
	}
	got := loaded.userKeys[string(pub.Marshal())]
	if len(got) != 1 || got[0] != name {
		t.Fatalf("listener users = %#v", got)
	}
	recs, err := ListAuthorizedKeys(path)
	if err != nil || len(recs) != 1 || recs[0].Fingerprint != fp || recs[0].Users[0] != name || recs[0].Authority {
		t.Fatalf("list = %#v err=%v", recs, err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("mode = %v err=%v", info, err)
	}

	fp2, already, err := RegisterAuthorizedKey(path, []string{name}, pub, "adssh", time.Time{})
	if err != nil || !already || fp2 != fp {
		t.Fatalf("second register: fp=%s already=%v err=%v", fp2, already, err)
	}
	recs, err = ListAuthorizedKeys(path)
	if err != nil || len(recs) != 1 {
		t.Fatalf("list after second = %#v err=%v", recs, err)
	}
}

func TestRegisterAuthorizedKeyRejects(t *testing.T) {
	t.Setenv("ADSSH_SSH_PERMIT_ROOT", "")
	name := testLoginName(t)
	pub := testEd25519(t)

	t.Run("root", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "authorized_keys")
		if _, _, err := RegisterAuthorizedKey(path, []string{"root"}, pub, "", time.Time{}); err == nil {
			t.Fatal("registered root")
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatal("root rejection created the file")
		}
	})

	t.Run("unknown", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "authorized_keys")
		if _, _, err := RegisterAuthorizedKey(path, []string{"nosuch-adssh-user"}, pub, "", time.Time{}); err == nil {
			t.Fatal("registered an unknown account")
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatal("unknown user created the file")
		}
	})

	t.Run("slash", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "authorized_keys")
		if _, _, err := RegisterAuthorizedKey(path, []string{"a/b"}, pub, "", time.Time{}); err == nil {
			t.Fatal("registered a slash name")
		}
	})

	t.Run("comment", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "authorized_keys")
		if _, _, err := RegisterAuthorizedKey(path, []string{name}, pub, "bad\nuser", time.Time{}); err == nil {
			t.Fatal("registered a comment with a newline")
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatal("bad comment created the file")
		}
	})

	t.Run("symlink", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "real")
		if err := os.WriteFile(target, []byte("keep\n"), 0600); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(dir, "authorized_keys")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		if _, _, err := RegisterAuthorizedKey(link, []string{name}, pub, "", time.Time{}); err == nil {
			t.Fatal("followed a symlink")
		}
		body, err := os.ReadFile(target)
		if err != nil || string(body) != "keep\n" {
			t.Fatalf("target changed: %q err=%v", body, err)
		}
	})

	t.Run("group-writable", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "authorized_keys")
		if err := os.WriteFile(path, []byte("keep\n"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0666); err != nil {
			t.Fatal(err)
		}
		if _, _, err := RegisterAuthorizedKey(path, []string{name}, pub, "", time.Time{}); err == nil {
			t.Fatal("wrote a group-readable file")
		}
		body, err := os.ReadFile(path)
		if err != nil || string(body) != "keep\n" {
			t.Fatalf("content = %q err=%v", body, err)
		}
	})

	t.Run("unparsable", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "authorized_keys")
		if err := os.WriteFile(path, []byte("not a key\n"), 0600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := RegisterAuthorizedKey(path, []string{name}, pub, "", time.Time{}); err == nil {
			t.Fatal("appended to a file the listener would reject")
		}
		body, err := os.ReadFile(path)
		if err != nil || string(body) != "not a key\n" {
			t.Fatalf("content = %q err=%v", body, err)
		}
	})

	t.Run("oversized", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "authorized_keys")
		body := []byte(strings.Repeat("a", maxAuthorizedKeyFile+1))
		if err := os.WriteFile(path, body, 0600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := RegisterAuthorizedKey(path, []string{name}, pub, "", time.Time{}); err == nil {
			t.Fatal("accepted an oversized file")
		}
		got, err := os.ReadFile(path)
		if err != nil || len(got) != len(body) {
			t.Fatalf("oversized file changed: %v", err)
		}
	})
}

func TestRegisterAuthorizedKeyDifferentLogin(t *testing.T) {
	t.Setenv("ADSSH_SSH_PERMIT_ROOT", "")
	other, err := user.Lookup("nobody")
	if err != nil || other.Uid == "0" || other.Username == "" {
		t.Skip("nobody is not a non-root local account")
	}
	name := testLoginName(t)
	if other.Username == name {
		t.Skip("current user is nobody")
	}
	path := filepath.Join(t.TempDir(), "authorized_keys")
	pub := testEd25519(t)
	if _, _, err := RegisterAuthorizedKey(path, []string{name}, pub, "", time.Time{}); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := RegisterAuthorizedKey(path, []string{other.Username}, pub, "", time.Time{}); err == nil {
		t.Fatal("merged a different login onto an existing key")
	}
	after, err := os.ReadFile(path)
	if err != nil || string(after) != string(before) {
		t.Fatal("different-login rejection rewrote the file")
	}
}

type expiryConn struct{ user string }

func (c expiryConn) User() string          { return c.user }
func (c expiryConn) SessionID() []byte     { return nil }
func (c expiryConn) ClientVersion() []byte { return nil }
func (c expiryConn) ServerVersion() []byte { return nil }
func (c expiryConn) RemoteAddr() net.Addr  { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1} }
func (c expiryConn) LocalAddr() net.Addr   { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 22} }

func TestKeyExpiryAtLogin(t *testing.T) {
	name := testLoginName(t)
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(priv.Public())
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "authorized_keys")
	future := time.Now().UTC().Add(time.Hour).Truncate(time.Second)
	if _, _, err := RegisterAuthorizedKey(path, []string{name}, pub, "adssh", future); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(data), `expiry="`) {
		t.Fatalf("line = %q err=%v", data, err)
	}
	loaded, err := loadAuthorizedKeys(path)
	if err != nil {
		t.Fatal(err)
	}
	cb := publicKeyCallback(loaded, SSHServerOptions{})
	if _, err := cb(expiryConn{user: name}, pub); err != nil {
		t.Fatal(err)
	}

	past := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	body := strings.TrimRight(string(ssh.MarshalAuthorizedKey(pub)), "\n")
	expired := []byte(`user="` + name + `",expiry="` + past.Format(time.RFC3339) + `" ` + body + " adssh\n")
	parsed, err := parseAuthorizedKeys(expired, path)
	if err != nil {
		t.Fatal(err)
	}
	cb = publicKeyCallback(parsed, SSHServerOptions{})
	if _, err := cb(expiryConn{user: name}, pub); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expired key err=%v", err)
	}

	if _, err := parseAuthorizedKeys([]byte(`user="`+name+`",expiry="yesterday" `+body+" adssh\n"), path); err == nil {
		t.Fatal("malformed expiry was accepted")
	}
	t.Setenv("ADSSH_KEYS_REQUIRE_EXPIRY", "yes")
	if _, err := parseAuthorizedKeys([]byte(`user="`+name+`" `+body+" adssh\n"), path); err == nil || !strings.Contains(err.Error(), "no expiry") {
		t.Fatalf("missing expiry err=%v", err)
	}
	t.Setenv("ADSSH_KEYS_REQUIRE_EXPIRY", "no")
	if _, err := parseAuthorizedKeys([]byte(`user="`+name+`" `+body+" adssh\n"), path); err != nil {
		t.Fatal(err)
	}
}
