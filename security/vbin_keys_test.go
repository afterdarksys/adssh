package security

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"

	"github.com/afterdarksys/adssh/internal/sys"
	"golang.org/x/crypto/ssh"
	"mvdan.cc/sh/v3/interp"
	"mvdan.cc/sh/v3/syntax"
)

func keysLogin(t *testing.T) string {
	t.Helper()
	u, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	if u.Username == "" || u.Username == "root" {
		t.Fatal("keys tests need a non-root local account")
	}
	return u.Username
}

func keysCtx(t *testing.T, stdout *bytes.Buffer) context.Context {
	t.Helper()
	var hctx context.Context
	runner, err := interp.New(
		interp.StdIO(nil, stdout, io.Discard),
		interp.ExecHandler(func(ctx context.Context, _ []string) error {
			hctx = ctx
			return nil
		}),
	)
	if err != nil {
		t.Fatal(err)
	}
	file, err := syntax.NewParser().Parse(strings.NewReader("capture"), "")
	if err != nil {
		t.Fatal(err)
	}
	if err := runner.Run(context.Background(), file); err != nil {
		t.Fatal(err)
	}
	if hctx == nil {
		t.Fatal("no handler context")
	}
	return hctx
}

func TestKeysGenerateAndAdd(t *testing.T) {
	t.Setenv("ADSSH_SSH_PERMIT_ROOT", "")
	name := keysLogin(t)
	dir := t.TempDir()
	keysFile := filepath.Join(dir, "authorized_keys")
	privPath := filepath.Join(dir, "id_ed25519")
	var out bytes.Buffer
	err := (keysBinary{}).Run(keysCtx(t, &out), []string{
		"keys", "generate", "--user", name, "--out", privPath, "--keys", keysFile,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "restart adssh --serve") {
		t.Fatalf("stdout = %q", out.String())
	}
	info, err := os.Stat(privPath)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("private mode = %v err=%v", info, err)
	}
	pemBytes, err := os.ReadFile(privPath)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.ParsePrivateKey(pemBytes)
	if err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(keysFile)
	if err != nil || bytes.Contains(body, []byte("PRIVATE")) || !bytes.Contains(body, []byte(`expiry="`)) {
		t.Fatalf("authorized_keys = %q err=%v", body, err)
	}
	loaded, err := sys.ListAuthorizedKeys(keysFile)
	if err != nil || len(loaded) != 1 || loaded[0].Users[0] != name {
		t.Fatalf("list = %#v err=%v", loaded, err)
	}
	if loaded[0].Fingerprint != ssh.FingerprintSHA256(signer.PublicKey()) {
		t.Fatal("registered fingerprint does not match the private key")
	}
	pubBody, err := os.ReadFile(privPath + ".pub")
	if err != nil || !bytes.Contains(pubBody, []byte(signer.PublicKey().Type())) {
		t.Fatalf("pub file = %q err=%v", pubBody, err)
	}

	again := bytes.Buffer{}
	if err := (keysBinary{}).Run(keysCtx(t, &again), []string{
		"keys", "add", "--user", name, "--pub", privPath + ".pub", "--keys", keysFile,
	}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(again.String(), "already registered") {
		t.Fatalf("second add = %q", again.String())
	}
	loaded, err = sys.ListAuthorizedKeys(keysFile)
	if err != nil || len(loaded) != 1 {
		t.Fatalf("after add = %#v err=%v", loaded, err)
	}
}

func TestKeysRejectsBadInput(t *testing.T) {
	t.Setenv("ADSSH_SSH_PERMIT_ROOT", "")
	name := keysLogin(t)
	dir := t.TempDir()
	keysFile := filepath.Join(dir, "authorized_keys")
	ctx := keysCtx(t, &bytes.Buffer{})

	if err := (keysBinary{}).Run(ctx, []string{"keys", "generate", "--out", filepath.Join(dir, "k")}); err == nil {
		t.Fatal("generate without --user")
	}
	if err := (keysBinary{}).Run(ctx, []string{"keys", "generate", "--user", name}); err == nil {
		t.Fatal("generate without --out")
	}
	if err := (keysBinary{}).Run(ctx, []string{"keys", "add", "--user", name}); err == nil {
		t.Fatal("add without --pub")
	}
	if err := (keysBinary{}).Run(ctx, []string{"keys", "generate", "--user", name, "--out", filepath.Join(dir, "long"), "--for", "9000h", "--keys", keysFile}); err == nil {
		t.Fatal("accepted --for past 366 days")
	}
	if _, err := os.Stat(keysFile); !os.IsNotExist(err) {
		t.Fatal("rejected flags created authorized_keys")
	}

	privPath := filepath.Join(dir, "exists")
	if err := os.WriteFile(privPath, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := (keysBinary{}).Run(ctx, []string{
		"keys", "generate", "--user", name, "--out", privPath, "--keys", keysFile,
	}); err == nil {
		t.Fatal("overwrote an existing private key")
	}
	body, err := os.ReadFile(privPath)
	if err != nil || string(body) != "keep" {
		t.Fatalf("existing private key = %q", body)
	}

	pemPath := filepath.Join(dir, "secret.pem")
	if err := os.WriteFile(pemPath, []byte("-----BEGIN OPENSSH PRIVATE KEY-----\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := (keysBinary{}).Run(ctx, []string{
		"keys", "add", "--user", name, "--pub", pemPath, "--keys", keysFile,
	}); err == nil || !strings.Contains(err.Error(), "private") {
		t.Fatalf("private key as --pub: %v", err)
	}

	out := filepath.Join(dir, "newkey")
	if err := (keysBinary{}).Run(ctx, []string{
		"keys", "generate", "--user", name, "--out", out, "--comment", "bad\nnote", "--keys", keysFile,
	}); err == nil {
		t.Fatal("accepted a comment with a newline")
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Fatal("bad comment left the private key")
	}
	if _, err := os.Stat(keysFile); !os.IsNotExist(err) {
		t.Fatal("bad comment wrote authorized_keys")
	}

	if err := (keysBinary{}).Run(ctx, []string{
		"keys", "generate", "--user", "root", "--out", filepath.Join(dir, "rootkey"), "--keys", keysFile,
	}); err == nil {
		t.Fatal("registered root")
	}
	if _, err := os.Stat(keysFile); !os.IsNotExist(err) {
		t.Fatal("root rejection wrote authorized_keys")
	}
	if _, err := os.Stat(filepath.Join(dir, "rootkey")); !os.IsNotExist(err) {
		t.Fatal("root rejection left a private key")
	}

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(priv.Public())
	if err != nil {
		t.Fatal(err)
	}
	pubPath := filepath.Join(dir, "one.pub")
	if err := os.WriteFile(pubPath, ssh.MarshalAuthorizedKey(sshPub), 0644); err != nil {
		t.Fatal(err)
	}
	if err := (keysBinary{}).Run(ctx, []string{
		"keys", "add", "--user", "nosuch-adssh-user", "--pub", pubPath, "--keys", keysFile,
	}); err == nil || !strings.Contains(err.Error(), "not a local account") {
		t.Fatalf("unknown user: %v", err)
	}
	if _, err := os.Stat(keysFile); !os.IsNotExist(err) {
		t.Fatal("unknown user wrote authorized_keys")
	}
}

func TestKeysAuditFailureWritesNothing(t *testing.T) {
	prev := authorizeKeyAudit
	t.Cleanup(func() { authorizeKeyAudit = prev })
	authorizeKeyAudit = func(string) error { return errors.New("audit down") }

	name := keysLogin(t)
	dir := t.TempDir()
	privPath := filepath.Join(dir, "id_ed25519")
	keysFile := filepath.Join(dir, "authorized_keys")
	err := (keysBinary{}).Run(keysCtx(t, &bytes.Buffer{}), []string{
		"keys", "generate", "--user", name, "--out", privPath, "--keys", keysFile,
	})
	if err == nil || !strings.Contains(err.Error(), "audit") {
		t.Fatalf("err = %v", err)
	}
	if _, statErr := os.Stat(privPath); !os.IsNotExist(statErr) {
		t.Fatal("audit failure left the private key")
	}
	if _, statErr := os.Stat(keysFile); !os.IsNotExist(statErr) {
		t.Fatal("audit failure wrote authorized_keys")
	}
}

func TestKeysDifferentLogin(t *testing.T) {
	t.Setenv("ADSSH_SSH_PERMIT_ROOT", "")
	other, err := user.Lookup("nobody")
	if err != nil || other.Uid == "0" {
		t.Skip("nobody is not a non-root local account")
	}
	name := keysLogin(t)
	dir := t.TempDir()
	keysFile := filepath.Join(dir, "authorized_keys")
	privPath := filepath.Join(dir, "id_ed25519")
	ctx := keysCtx(t, &bytes.Buffer{})
	if err := (keysBinary{}).Run(ctx, []string{
		"keys", "generate", "--user", name, "--out", privPath, "--keys", keysFile,
	}); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(keysFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := (keysBinary{}).Run(ctx, []string{
		"keys", "add", "--user", other.Username, "--pub", privPath + ".pub", "--keys", keysFile,
	}); err == nil {
		t.Fatal("same key registered for a different login")
	}
	after, err := os.ReadFile(keysFile)
	if err != nil || string(after) != string(before) {
		t.Fatal("different login rewrote authorized_keys")
	}
}
