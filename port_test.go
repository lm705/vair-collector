package main

import (
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestParsePortFlag(t *testing.T) {
	for _, c := range []struct {
		args []string
		port int
		set  bool
		bad  bool
	}{
		{nil, 0, false, false},
		{[]string{"xray.exe"}, 0, false, false},
		{[]string{"xray.exe", "--port", "8090"}, 8090, true, false},
		{[]string{"--port=8091", "xray.exe"}, 8091, true, false},
		{[]string{"-port", "8092"}, 8092, true, false},
		{[]string{"--port"}, 0, true, true},
		{[]string{"--port", "x"}, 0, true, true},
		{[]string{"--port", "70000"}, 0, true, true},
	} {
		p, set, err := parsePortFlag(c.args)
		if p != c.port || set != c.set || (err != nil) != c.bad {
			t.Errorf("%v: got %d %v %v", c.args, p, set, err)
		}
	}
}

// askWith runs askPort on scripted input and returns the chosen port.
func askWith(t *testing.T, input io.Reader, def int, timeout time.Duration) (int, string) {
	t.Helper()
	var out strings.Builder
	ln, p, err := askPort(input, &out, def, timeout)
	if err != nil {
		t.Fatalf("askPort: %v\n%s", err, out.String())
	}
	ln.Close()
	return p, out.String()
}

// A port another program holds on IPv4 only is busy, even though a dual-stack
// listener could still bind it on Windows.
func TestListenPortIPv4Busy(t *testing.T) {
	p := freePort(t)
	l4, err := net.Listen("tcp4", fmt.Sprintf("0.0.0.0:%d", p))
	if err != nil {
		t.Fatal(err)
	}
	defer l4.Close()
	if ln, err := listenPort(p); err == nil {
		ln.Close()
		t.Fatalf("port %d held on IPv4 was taken", p)
	}
	ln, got, err := listenFrom(p)
	if err != nil || got == p || len(ln) == 0 {
		t.Fatalf("listenFrom: %d %v", got, err)
	}
	ln.Close()
}

func TestAskPort(t *testing.T) {
	free := freePort(t)
	busyLn, err := listenPort(free)
	if err != nil {
		t.Fatal(err)
	}
	defer busyLn.Close()
	other := freePort(t)

	// Enter keeps the suggestion.
	if p, _ := askWith(t, strings.NewReader("\n"), other, time.Second); p != other {
		t.Errorf("Enter: got %d, want %d", p, other)
	}
	// A typed port wins; junk and a busy port are asked again.
	in := "abc\n" + strconv.Itoa(free) + "\n" + strconv.Itoa(other) + "\n"
	if p, out := askWith(t, strings.NewReader(in), 8080, time.Second); p != other || !strings.Contains(out, "busy") {
		t.Errorf("typed: got %d, want %d\n%s", p, other, out)
	}
	// No answer: the suggestion after the timeout.
	pr, pw := io.Pipe()
	defer pw.Close()
	if p, out := askWith(t, pr, other, 200*time.Millisecond); p != other || !strings.Contains(out, "using") {
		t.Errorf("timeout: got %d, want %d\n%s", p, other, out)
	}
	// End of input with the suggestion busy: the next free port.
	if p, _ := askWith(t, strings.NewReader(""), free, time.Second); p == free || p < free {
		t.Errorf("busy default: got %d", p)
	}
}
