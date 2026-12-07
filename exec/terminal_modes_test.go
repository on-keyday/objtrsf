//go:build !js

package exec

import (
	"bytes"
	"strings"
	"testing"
)

// The reset is written to a terminal the caller may not own — an ssh channel
// rather than os.Stdout — so what matters is that ONE call emits both groups.
// A caller that writes only one leaves either a stranded alternate screen or a
// terminal still sending mouse reports at its owner's shell prompt.
func TestWriteTerminalReset_EmitsBothGroups(t *testing.T) {
	var buf bytes.Buffer
	WriteTerminalReset(&buf)
	got := buf.String()

	for _, want := range []string{
		"\x1b[?1049l", // screen group: leave the alternate screen
		"\x1b[r",      // screen group: reset the scroll region (DECSTBM)
		"\x1b[?6l",    // screen group: reset origin mode (DECOM)
		"\x1b[?1006l", // input group: SGR mouse reporting off
		"\x1b[?2004l", // input group: bracketed paste off
		"\x1b[?2031l", // input group: colour-scheme notifications off
		"\x1b[<99u",   // input group: kitty keyboard protocol stack emptied
	} {
		if !strings.Contains(got, want) {
			t.Errorf("WriteTerminalReset output is missing %q", want)
		}
	}
}

func TestWriteTerminalReset_IsExactlyTheTwoConsts(t *testing.T) {
	var buf bytes.Buffer
	WriteTerminalReset(&buf)
	if want := ScreenModeReset + InputModeReset; buf.String() != want {
		t.Errorf("WriteTerminalReset wrote %q, want ScreenModeReset+InputModeReset", buf.String())
	}
}

// DECSTBM and DECOM each home the cursor, so on a terminal already at defaults
// the reset used to move the caller's next output to row 1. Both are wrapped in
// DECSC/DECRC, which keeps the position: the save must come before the first of
// them and the restore after the last.
func TestScreenModeReset_KeepsTheCursorAcrossTheHomingResets(t *testing.T) {
	save := strings.Index(ScreenModeReset, "\x1b7")
	restore := strings.LastIndex(ScreenModeReset, "\x1b8")
	stbm := strings.Index(ScreenModeReset, "\x1b[r")
	decom := strings.Index(ScreenModeReset, "\x1b[?6l")
	if save < 0 || restore < 0 {
		t.Fatalf("ScreenModeReset has no DECSC/DECRC pair: %q", ScreenModeReset)
	}
	if !(save < stbm && save < decom && stbm < restore && decom < restore) {
		t.Fatalf("DECSTBM (%d) and DECOM (%d) must sit between DECSC (%d) and DECRC (%d)", stbm, decom, save, restore)
	}
}

// The harness server now restores more than DEC private modes on an attach —
// the keypad mode, modifyOtherKeys, the cursor style, charset designations and
// the palette — so a detach has to hand those back too, or an operator's shell
// keeps a session's cursor shape, colours or line-drawing charset.
func TestWriteTerminalReset_ClearsTheRestoredState(t *testing.T) {
	var buf bytes.Buffer
	WriteTerminalReset(&buf)
	got := buf.String()
	for _, want := range []string{
		"\x1b>",      // DECKPNM: numeric keypad
		"\x1b[0 q",   // DECSCUSR: the terminal's default cursor style
		"\x1b(B",     // G0 back to ASCII
		"\x1b)B",     // G1 back to ASCII
		"\x0f",       // SI: G0 invoked
		"\x1b]104\a", // the whole palette
		"\x1b]110\a", // foreground
		"\x1b]111\a", // background
		"\x1b]112\a", // cursor colour
	} {
		if !strings.Contains(got, want) {
			t.Errorf("WriteTerminalReset output is missing %q", want)
		}
	}
	// DECRC restores the charset state DECSC saved, so the charset resets must
	// come after the cursor restore or it undoes them.
	if strings.LastIndex(got, "\x1b8") > strings.Index(got, "\x1b(B") {
		t.Errorf("a charset reset precedes DECRC, which would undo it")
	}
}
