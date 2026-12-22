package main

// port.go — which port the web UI listens on.
//
//   - `--port N` (also `--port=N`, `-port N`) picks it outright; a busy port
//     is an error, said plainly.
//   - Otherwise, when the collector runs in a console (a double-click on the
//     .exe, a terminal), it asks first. Enter keeps the suggested port — the
//     one used last time, 8080 the first time — and so does no answer within
//     portPromptTimeout, so an unattended start (Task Scheduler, autostart)
//     still comes up.
//   - Without a console (stdin a pipe, a service) it takes the suggested port
//     without asking.
//
// The port actually used is remembered in the settings as the next suggestion.

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

// portPromptTimeout is how long the start-up question waits before taking the
// suggested port.
const portPromptTimeout = 20 * time.Second

// parsePortFlag finds --port in the arguments. set is false when it isn't
// there; err when it is but its value isn't a port.
func parsePortFlag(args []string) (port int, set bool, err error) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		name, val, hasVal := strings.Cut(a, "=")
		if name != "--port" && name != "-port" {
			continue
		}
		if !hasVal {
			if i+1 >= len(args) {
				return 0, true, fmt.Errorf("%s needs a port number", name)
			}
			val = args[i+1]
		}
		p, err := parsePort(val)
		if err != nil {
			return 0, true, fmt.Errorf("%s %q: %v", name, val, err)
		}
		return p, true, nil
	}
	return 0, false, nil
}

func parsePort(s string) (int, error) {
	p, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || p < 1 || p > 65535 {
		return 0, errors.New("not a port (1–65535)")
	}
	return p, nil
}

// suggestedPort is the port to offer: the last one used, else the default.
func suggestedPort() int {
	settingsMu.RLock()
	p := appSettings.WebPort
	settingsMu.RUnlock()
	if p < 1 || p > 65535 {
		return webPort
	}
	return p
}

// rememberPort stores the port used, as the next start's suggestion.
func rememberPort(p int) {
	settingsMu.Lock()
	changed := appSettings.WebPort != p
	appSettings.WebPort = p
	settingsMu.Unlock()
	if changed {
		saveSettings()
	}
}

// listenPort opens the web UI's listener on every interface, as before.
//
// IPv4 is checked on its own first: on Windows a dual-stack listener binds
// next to a program that holds the port on IPv4 only (seen with a vendor
// service on 0.0.0.0:8080), and then "localhost" reaches the collector while
// 127.0.0.1 reaches the other program. Such a port counts as busy.
func listenPort(p int) (net.Listener, error) {
	addr := fmt.Sprintf(":%d", p)
	l4, err := net.Listen("tcp4", addr)
	if err != nil {
		return nil, err
	}
	l4.Close()
	return net.Listen("tcp", addr)
}

// listenFrom takes def or, when it is busy, the first free port of the 50
// after it.
func listenFrom(def int) (net.Listener, int, error) {
	for p := def; p <= def+50 && p <= 65535; p++ {
		if ln, err := listenPort(p); err == nil {
			return ln, p, nil
		}
	}
	return nil, 0, fmt.Errorf("port %d and the 50 after it are busy (choose one with --port N)", def)
}

// stdinIsConsole reports whether someone can answer a question: stdin is a
// terminal rather than a pipe or a file.
func stdinIsConsole() bool {
	fi, err := os.Stdin.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

// openWebListener decides the port (flag, question or suggestion) and returns
// the listener already bound to it, so nothing can take the port in between.
func openWebListener(args []string) (net.Listener, int, error) {
	p, set, err := parsePortFlag(args)
	if err != nil {
		return nil, 0, err
	}
	if set {
		ln, err := listenPort(p)
		if err != nil {
			return nil, 0, fmt.Errorf("port %d is busy or not allowed: %v", p, err)
		}
		rememberPort(p)
		return ln, p, nil
	}
	def := suggestedPort()
	if !stdinIsConsole() {
		// Nobody to ask: an unattended start comes up on the next free port
		// rather than not at all.
		ln, p, err := listenFrom(def)
		if err != nil {
			return nil, 0, err
		}
		if p != def {
			fmt.Printf("⚠  port %d is busy — using %d\n", def, p)
		}
		return ln, p, nil
	}
	ln, p, err := askPort(os.Stdin, os.Stdout, def, portPromptTimeout)
	if err != nil {
		return nil, 0, err
	}
	rememberPort(p)
	return ln, p, nil
}

// askPort asks for the port until it gets one that can be listened on. An
// empty answer, the end of input or no answer within timeout takes def — or,
// when def is busy, the first free port after it.
func askPort(in io.Reader, out io.Writer, def int, timeout time.Duration) (net.Listener, int, error) {
	// One reader for the whole conversation: a goroutine per question would
	// leave the previous one competing for the next line.
	lines := make(chan string)
	go func() {
		r := bufio.NewReader(in)
		for {
			s, err := r.ReadString('\n')
			if s != "" || err == nil {
				lines <- s
			}
			if err != nil {
				close(lines)
				return
			}
		}
	}()
	for {
		fmt.Fprintf(out, "Web UI port [%d] — Enter to keep it (taken automatically in %d s): ", def, int(timeout/time.Second))
		answer, answered := "", true
		select {
		case s, ok := <-lines:
			if !ok {
				answered = false // no more input
			}
			answer = strings.TrimSpace(s)
		case <-time.After(timeout):
			answered = false
			fmt.Fprintln(out)
		}
		if !answered || answer == "" {
			if ln, err := listenPort(def); err == nil {
				if !answered {
					fmt.Fprintf(out, "    using %d\n", def)
				}
				return ln, def, nil
			}
			if !answered {
				// Nobody to ask again: take the next free port.
				ln, p, err := listenFrom(def)
				if err == nil {
					fmt.Fprintf(out, "    %d is busy — using %d\n", def, p)
				}
				return ln, p, err
			}
			fmt.Fprintf(out, "    %d is busy — enter another port\n", def)
			continue
		}
		p, err := parsePort(answer)
		if err != nil {
			fmt.Fprintf(out, "    %q is %v\n", answer, err)
			continue
		}
		ln, err := listenPort(p)
		if err != nil {
			fmt.Fprintf(out, "    %d is busy or not allowed — enter another port\n", p)
			continue
		}
		return ln, p, nil
	}
}
