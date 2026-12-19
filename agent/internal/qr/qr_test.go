package qr

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestEncodeMatrixMatchesTS(t *testing.T) {
	nodePath, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not found in PATH")
	}

	const input = "https://auth.example.org/ssh/BCDF-GHJK"
	tsPath, err := filepath.Abs(filepath.Join("..", "..", "..", "src", "qr.ts"))
	if err != nil {
		t.Fatalf("resolve src/qr.ts: %v", err)
	}
	if _, statErr := os.Stat(tsPath); statErr != nil {
		t.Skipf("src/qr.ts not present: %v", statErr)
	}
	script := fmt.Sprintf(`import { renderQrSvg } from %q; process.stdout.write(renderQrSvg(%q));`, tsPath, input)
	out, err := exec.Command(nodePath, "--input-type=module", "-e", script).CombinedOutput()
	if err != nil {
		if strings.Contains(string(out), "ERR_UNKNOWN_FILE_EXTENSION") {
			t.Skip("skipping TS cross-check: node in PATH lacks native TypeScript support (requires Node >= 23.6)")
		}
		t.Fatalf("node renderQrSvg failed: %v\noutput: %s", err, string(out))
	}
	svg := string(out)

	vbRe := regexp.MustCompile(`viewBox="0 0 (\d+) (\d+)"`)
	vbMatch := vbRe.FindStringSubmatch(svg)
	if vbMatch == nil {
		t.Fatalf("missing viewBox in SVG: %s", svg)
	}
	viewSize, _ := strconv.Atoi(vbMatch[1])
	const tsQuietZone = 4
	wantSize := viewSize - tsQuietZone*2
	if wantSize != 29 {
		t.Fatalf("expected version 3 (29x29) for %q, got %dx%d", input, wantSize, wantSize)
	}

	want := make([][]bool, wantSize)
	for r := range want {
		want[r] = make([]bool, wantSize)
	}
	pathRe := regexp.MustCompile(`M(\d+) (\d+)h(\d+)v1h-\d+z`)
	for _, m := range pathRe.FindAllStringSubmatch(svg, -1) {
		x, _ := strconv.Atoi(m[1])
		y, _ := strconv.Atoi(m[2])
		runLen, _ := strconv.Atoi(m[3])
		r := y - tsQuietZone
		for dx := 0; dx < runLen; dx++ {
			c := x - tsQuietZone + dx
			want[r][c] = true
		}
	}

	got, err := EncodeMatrix(input)
	if err != nil {
		t.Fatalf("EncodeMatrix failed: %v", err)
	}
	if len(got) != wantSize {
		t.Fatalf("got size %d, want %d", len(got), wantSize)
	}
	for r := 0; r < wantSize; r++ {
		if len(got[r]) != wantSize {
			t.Fatalf("row %d len %d, want %d", r, len(got[r]), wantSize)
		}
		for c := 0; c < wantSize; c++ {
			if got[r][c] != want[r][c] {
				t.Fatalf("cell (%d,%d) mismatch: got %v, want %v", r, c, got[r][c], want[r][c])
			}
		}
	}
}

func TestRenderANSIFormat(t *testing.T) {
	const input = "https://auth.example.org/ssh/BCDF-GHJK"
	rendered, err := RenderANSI(input, "  ", "\r\n", true)
	if err != nil {
		t.Fatalf("RenderANSI failed: %v", err)
	}
	if !strings.HasSuffix(rendered, "\r\n") {
		t.Fatalf("expected trailing CRLF")
	}
	lines := strings.Split(strings.TrimSuffix(rendered, "\r\n"), "\r\n")
	if len(lines) != 17 {
		t.Fatalf("expected 17 lines for v3 (29+4=33 modules -> ceil(33/2)=17), got %d", len(lines))
	}
	for i, line := range lines {
		if !strings.HasPrefix(line, "  \x1b[30;107m") || !strings.HasSuffix(line, "\x1b[0m") {
			t.Fatalf("line %d missing expected indent/ANSI wrap: %q", i, line)
		}
		stripped := strings.TrimSuffix(strings.TrimPrefix(line, "  \x1b[30;107m"), "\x1b[0m")
		visualWidth := 2 + utf8.RuneCountInString(stripped)
		if visualWidth != 35 {
			t.Fatalf("line %d visual width = %d, want 35", i, visualWidth)
		}
	}
	if !strings.ContainsAny(rendered, "█▀▄") {
		t.Fatalf("expected half-block glyphs in rendered QR")
	}

	plain, err := RenderANSI(input, "", "\n", false)
	if err != nil {
		t.Fatalf("RenderANSI plain failed: %v", err)
	}
	if strings.Contains(plain, "\x1b[") {
		t.Fatalf("expected no ANSI escape sequences when ansiColor=false")
	}
}

func TestEncodeMatrixTooLong(t *testing.T) {
	if _, err := EncodeMatrix(strings.Repeat("a", 214)); err == nil {
		t.Fatalf("expected error for input exceeding Version 10 ECC-M capacity")
	}
}
