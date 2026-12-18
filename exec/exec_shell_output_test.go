//go:build !js

package exec

import (
	"bytes"
	"io"
	"strings"
	"testing"
)

// Without a hook the chain is today's: the watcher on stdout, and on the way
// out exactly the full reset (the session set nothing the watcher resets).
func TestShellOutputWithoutHookIsTheWatcherOnStdout(t *testing.T) {
	var stdout bytes.Buffer
	out, finish := shellOutput(&stdout, ShellOptions{})
	out.Write([]byte("hello\x1b[1mworld"))
	if got := stdout.String(); got != "hello\x1b[1mworld" {
		t.Fatalf("session bytes reached stdout as %q", got)
	}
	stdout.Reset()
	finish()
	if got, want := stdout.String(), ScreenModeReset+InputModeReset; got != want {
		t.Fatalf("reset = %q, want %q", got, want)
	}
}

type recordingCloser struct {
	seen  bytes.Buffer
	to    *bytes.Buffer
	order *[]string
}

func (r *recordingCloser) Write(p []byte) (int, error) {
	r.seen.Write(p)
	r.to.WriteString("X")
	return len(p), nil
}

func (r *recordingCloser) Close() error {
	r.to.WriteString("CLOSED")
	*r.order = append(*r.order, "close")
	return nil
}

// A hook wraps stdout; the watcher wraps the hook, so it still sees the
// session's own bytes (a palette set it must take off on the way out), and
// the hook's Close runs before the reset reaches the terminal.
func TestShellOutputHookSeesTheSessionAndClosesBeforeTheReset(t *testing.T) {
	var stdout bytes.Buffer
	var order []string
	var rec *recordingCloser
	opts := ShellOptions{Output: func(w io.Writer) io.Writer {
		rec = &recordingCloser{to: &stdout, order: &order}
		return rec
	}}
	out, finish := shellOutput(&stdout, opts)
	session := "\x1b]4;1;rgb:ff/00/00\x07text"
	out.Write([]byte(session))
	if rec.seen.String() != session {
		t.Fatalf("hook saw %q, want the session's bytes", rec.seen.String())
	}
	finish()
	got := stdout.String()
	if !strings.HasPrefix(got, "XCLOSED") {
		t.Fatalf("stdout = %q, want the hook's output then its Close before anything else", got)
	}
	rest := strings.TrimPrefix(got, "XCLOSED")
	if !strings.HasPrefix(rest, ScreenModeReset) || !strings.Contains(rest, "\x1b]104\a") || !strings.HasSuffix(rest, InputModeReset) {
		t.Fatalf("reset after Close = %q, want ScreenModeReset, the palette reset, InputModeReset", rest)
	}
}

type plainWriter struct{ to *bytes.Buffer }

func (p plainWriter) Write(b []byte) (int, error) { return p.to.Write(b) }

// A hook that is not a Closer is fine: nothing to close, the reset follows.
func TestShellOutputHookWithoutCloser(t *testing.T) {
	var stdout bytes.Buffer
	out, finish := shellOutput(&stdout, ShellOptions{Output: func(w io.Writer) io.Writer { return plainWriter{to: &stdout} }})
	out.Write([]byte("a"))
	finish()
	if got, want := stdout.String(), "a"+ScreenModeReset+InputModeReset; got != want {
		t.Fatalf("stdout = %q, want %q", got, want)
	}
}
