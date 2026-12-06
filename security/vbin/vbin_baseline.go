package vbin

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/afterdarksys/adssh/internal/config"
	"github.com/afterdarksys/adssh/security"
	"golang.org/x/sys/unix"
)

const baselineHistoryMax = 32

type baselineSnap struct {
	SHA256 string    `json:"sha256"`
	Size   int64     `json:"size"`
	SetAt  time.Time `json:"set_at"`
}

type baselineDoc struct {
	V       int            `json:"v"`
	Path    string         `json:"path"`
	Current baselineSnap   `json:"current"`
	History []baselineSnap `json:"history"`
}

var baselineAudit = func(event string) error { return security.LogEvent(event) }

func watchBaseline(ctx context.Context, args []string) error {
	if len(args) != 2 {
		return fmt.Errorf("usage: %s", (watchBinary{}).Usage())
	}
	action := args[0]
	switch action {
	case "set", "check", "rebaseline", "history":
	default:
		return fmt.Errorf("usage: %s", (watchBinary{}).Usage())
	}
	abs, err := filepath.Abs(investigationPath(ctx, args[1]))
	if err != nil {
		return fmt.Errorf("watch: %w", err)
	}
	store, err := baselinePath(abs)
	if err != nil {
		return err
	}
	switch action {
	case "history":
		doc, err := readBaseline(store, abs)
		if err != nil {
			return err
		}
		if err := baselineAudit(fmt.Sprintf("WATCH_BASELINE_HISTORY path=%s count=%d", abs, len(doc.History)+1)); err != nil {
			return fmt.Errorf("watch: audit: %w", err)
		}
		return printBaselineHistory(ctx, doc)
	case "check":
		doc, err := readBaseline(store, abs)
		if err != nil {
			return err
		}
		digest, info, err := investigationHash(ctx, abs)
		if err != nil {
			return err
		}
		match := subtle.ConstantTimeCompare([]byte(doc.Current.SHA256), []byte(digest)) == 1
		if err := baselineAudit(fmt.Sprintf("WATCH_BASELINE_CHECK path=%s match=%t", abs, match)); err != nil {
			return fmt.Errorf("watch: audit: %w", err)
		}
		fmt.Fprintf(commandStdout(ctx), "path=%s\nsha256=%s\nsize=%d\nmatch=%t\n", abs, digest, info.Size(), match)
		if !match {
			return fmt.Errorf("watch: hash differs from baseline")
		}
		return nil
	case "set":
		if _, err := os.Lstat(store); err == nil {
			return fmt.Errorf("watch: baseline exists for %s; use rebaseline", abs)
		}
		digest, info, err := investigationHash(ctx, abs)
		if err != nil {
			return err
		}
		doc := baselineDoc{
			V: 1, Path: abs,
			Current: baselineSnap{SHA256: digest, Size: info.Size(), SetAt: time.Now().UTC()},
		}
		if err := baselineAudit(fmt.Sprintf("WATCH_BASELINE_SET path=%s sha256=%s", abs, digest)); err != nil {
			return fmt.Errorf("watch: audit: %w", err)
		}
		return writeBaselineNew(store, doc)
	default:
		doc, err := readBaseline(store, abs)
		if err != nil {
			return err
		}
		digest, info, err := investigationHash(ctx, abs)
		if err != nil {
			return err
		}
		doc.History = append(doc.History, doc.Current)
		if len(doc.History) > baselineHistoryMax {
			doc.History = doc.History[len(doc.History)-baselineHistoryMax:]
		}
		doc.Current = baselineSnap{SHA256: digest, Size: info.Size(), SetAt: time.Now().UTC()}
		if err := baselineAudit(fmt.Sprintf("WATCH_BASELINE_REBASE path=%s sha256=%s", abs, digest)); err != nil {
			return fmt.Errorf("watch: audit: %w", err)
		}
		return writeBaselineReplace(store, doc)
	}
}

func printBaselineHistory(ctx context.Context, doc baselineDoc) error {
	out := commandStdout(ctx)
	snaps := append(append([]baselineSnap{}, doc.History...), doc.Current)
	for i, snap := range snaps {
		fmt.Fprintf(out, "%d set_at=%s sha256=%s size=%d\n", i+1, snap.SetAt.UTC().Format(time.RFC3339), snap.SHA256, snap.Size)
	}
	return nil
}

func baselineDir() string {
	if d := os.Getenv("ADSSH_BASELINE_DIR"); d != "" {
		return d
	}
	return filepath.Join(config.XDGConfigHome(), "baselines")
}

func baselinePath(abs string) (string, error) {
	dir := baselineDir()
	if err := ensureBaselineDir(dir); err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(abs))
	return filepath.Join(dir, hex.EncodeToString(sum[:])+".json"), nil
}

func ensureBaselineDir(dir string) error {
	if dir == "" || len(dir) > 4096 || bytes.ContainsRune([]byte(dir), 0) {
		return fmt.Errorf("watch: baseline directory is empty or unsafe")
	}
	info, err := os.Lstat(dir)
	if os.IsNotExist(err) {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return fmt.Errorf("watch: %w", err)
		}
		info, err = os.Lstat(dir)
	}
	if err != nil {
		return fmt.Errorf("watch: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("watch: baseline directory is not a real directory")
	}
	if info.Mode().Perm()&0022 != 0 {
		return fmt.Errorf("watch: baseline directory is group or world writable")
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("watch: baseline directory is not owned by this user")
	}
	return nil
}

func readBaseline(path, abs string) (baselineDoc, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return baselineDoc{}, fmt.Errorf("watch: no baseline for %s", abs)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return baselineDoc{}, err
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || st.Size() <= 0 || st.Size() > 64<<10 {
		return baselineDoc{}, fmt.Errorf("watch: baseline record is not a private regular file")
	}
	raw := make([]byte, st.Size())
	if _, err := io.ReadFull(f, raw); err != nil {
		return baselineDoc{}, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var doc baselineDoc
	if err := dec.Decode(&doc); err != nil || doc.V != 1 || doc.Path != abs || doc.Current.SHA256 == "" {
		return baselineDoc{}, fmt.Errorf("watch: baseline record does not match %s", abs)
	}
	return doc, nil
}

func writeBaselineNew(path string, doc baselineDoc) error {
	raw, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return fmt.Errorf("watch: %w", err)
	}
	return finishBaseline(f, path, raw, true)
}

func writeBaselineReplace(path string, doc baselineDoc) error {
	raw, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return fmt.Errorf("watch: %w", err)
	}
	if err := finishBaseline(f, tmp, raw, true); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("watch: %w", err)
	}
	return nil
}

func finishBaseline(f *os.File, path string, raw []byte, removeOnFail bool) error {
	_, werr := f.Write(raw)
	serr := f.Sync()
	cerr := f.Close()
	if werr != nil || serr != nil || cerr != nil {
		if removeOnFail {
			os.Remove(path)
		}
		return fmt.Errorf("watch: write baseline: %v", firstKeysErr(werr, serr, cerr))
	}
	return nil
}
