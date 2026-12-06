// Threats: both readers open a caller-supplied path. A symlink is refused
// with O_NOFOLLOW, and a device node, directory, socket, or pipe is refused
// before any parser runs. The audit line is the path and counts. Packet
// payloads and file bytes are not written to the audit log. A failure from
// the audit hook returns before anything is printed. Not covered: a path
// that policy has already allowed.
package vbin

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/afterdarksys/adssh/security"
)

// observeAudit records a read. Tests replace it. A failure must print nothing.
var observeAudit = func(event string) error { return security.LogEvent(event) }

func openObserveFile(path string, maxSize int64) (*os.File, error) {
	if path == "" || len(path) > 4096 || strings.ContainsRune(path, 0) || strings.ContainsAny(path, "\r\n") {
		return nil, fmt.Errorf("refusing path")
	}
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if st.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%s is a symlink", path)
	}
	if !st.Mode().IsRegular() || st.Mode()&(os.ModeDevice|os.ModeCharDevice|os.ModeNamedPipe|os.ModeSocket) != 0 {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	if st.Size() <= 0 || st.Size() > maxSize {
		return nil, fmt.Errorf("%s is %d bytes; the limit is %d", path, st.Size(), maxSize)
	}
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	st2, err := f.Stat()
	if err != nil || !st2.Mode().IsRegular() || st2.Size() <= 0 || st2.Size() > maxSize {
		f.Close()
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	return f, nil
}

func emitObserved(ctx context.Context, event, body string) error {
	if err := observeAudit(event); err != nil {
		return err
	}
	_, err := io.WriteString(commandStdout(ctx), body)
	return err
}
