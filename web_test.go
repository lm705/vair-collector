package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// ask sends a request to the interface as something at that Host would.
func ask(t *testing.T, method, path, body string, headers ...string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Host = "localhost:8080"
	for i := 0; i+1 < len(headers); i += 2 {
		if headers[i] == "Host" {
			r.Host = headers[i+1]
		} else {
			r.Header.Set(headers[i], headers[i+1])
		}
	}
	w := httptest.NewRecorder()
	webInterface().ServeHTTP(w, r)
	return w
}

// withSettings puts settings in force for one test.
func withSettings(t *testing.T, s AppSettings) {
	t.Helper()
	settingsMu.Lock()
	saved, unread := appSettings, settingsUnread
	appSettings, settingsUnread = s, nil
	settingsMu.Unlock()
	t.Cleanup(func() {
		settingsMu.Lock()
		appSettings, settingsUnread = saved, unread
		settingsMu.Unlock()
		os.Remove(settingsPath())
	})
}

func TestOnlyTheOwnPageIsAnswered(t *testing.T) {
	for _, c := range []struct {
		name, method, path string
		headers            []string
		status             int
	}{
		{"the page", "GET", "/", nil, 200},
		{"the page, by a link from another site", "GET", "/", []string{"Sec-Fetch-Site", "cross-site"}, 200},
		{"by address", "GET", "/", []string{"Host", "127.0.0.1:8080"}, 200},
		{"by the IPv6 address", "GET", "/", []string{"Host", "[::1]:8080"}, 200},
		{"the page's request", "GET", "/api/settings", []string{"Sec-Fetch-Site", "same-origin"}, 200},
		{"the page's POST", "POST", "/api/ping/stop", []string{"Sec-Fetch-Site", "same-origin", "Origin", "http://localhost:8080"}, 200},
		{"a program on this computer", "GET", "/api/settings", nil, 200},
		{"another site", "GET", "/api/settings", []string{"Sec-Fetch-Site", "cross-site"}, 403},
		{"another site, an old browser", "POST", "/api/ping/stop", []string{"Origin", "https://example.com"}, 403},
		{"another port of this computer", "POST", "/api/ping/stop", []string{"Origin", "http://localhost:3000"}, 403},
		{"a page without an origin", "POST", "/api/ping/stop", []string{"Origin", "null"}, 403},
		{"another site's name for 127.0.0.1", "GET", "/", []string{"Host", "example.com:8080"}, 403},
		{"such a name in the API", "GET", "/api/settings", []string{"Host", "localhost.example.com:8080"}, 403},
		{"a change with a GET", "GET", "/api/ping/all", nil, 405},
		{"no such page", "GET", "/etc", nil, 404},
	} {
		if w := ask(t, c.method, c.path, "", c.headers...); w.Code != c.status {
			t.Errorf("%s: %d, want %d", c.name, w.Code, c.status)
		} else if w.Header().Get("Access-Control-Allow-Origin") != "" {
			t.Errorf("%s: open to other sites", c.name)
		}
	}
}

func TestTheTokenStaysHere(t *testing.T) {
	s := defaultSettings()
	s.GithubPAT = "secret-token"
	withSettings(t, s)
	if w := ask(t, "GET", "/api/settings", ""); strings.Contains(w.Body.String(), "secret-token") || !strings.Contains(w.Body.String(), `"github_pat_set":true`) {
		t.Fatalf("the page is told: %s", w.Body)
	}
	save := func(body, want string) {
		t.Helper()
		if w := ask(t, "POST", "/api/settings", body); w.Code != 200 {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
		if got := currentGithubPAT(); got != want {
			t.Fatalf("after %s the token is %q, want %q", body, got, want)
		}
	}
	save(`{"github_owner":"o"}`, "secret-token")
	save(`{"github_owner":"o","github_pat":"  another "}`, "another")
	save(`{"github_owner":"o","github_pat_forget":true}`, "")
}

func TestImportNamesNoPrograms(t *testing.T) {
	s := defaultSettings()
	s.XrayPath, s.WebPort = "mine", 8090
	withSettings(t, s)
	in := defaultSettings()
	in.XrayPath, in.SingboxPath, in.GeoCountryPath, in.WebPort, in.GithubOwner = `\\server\x.exe`, "theirs", "theirs", 1, "o"
	body, _ := json.Marshal(in)
	if w := ask(t, "POST", "/api/import", string(body)); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	settingsMu.RLock()
	got := appSettings
	settingsMu.RUnlock()
	if got.GithubOwner != "o" || got.XrayPath != "mine" || got.SingboxPath != "" || got.GeoCountryPath != "" || got.WebPort != 8090 {
		t.Errorf("after the import: %+v", got)
	}
	for _, bad := range []string{`{}`, `[]`, `{"a":1}`, `x`} {
		if w := ask(t, "POST", "/api/import", bad); w.Code != 400 {
			t.Errorf("import of %s: %d", bad, w.Code)
		}
	}
}

func TestOnlyChosenFilesAreRunOrRead(t *testing.T) {
	withSettings(t, defaultSettings())
	file := filepath.Join(t.TempDir(), "list.txt")
	os.WriteFile(file, []byte("https://example.com/a.txt\n"), 0600)
	refused := func(path string) bool {
		return strings.Contains(ask(t, "POST", path, "").Body.String(), "choose the file")
	}
	read := "/api/read-source-file?path=" + strings.ReplaceAll(file, `\`, "%5C")
	if !refused(read) {
		t.Error("a file nobody chose was read")
	}
	if w := ask(t, "POST", "/api/engine?kind=xray", file); !strings.Contains(w.Body.String(), "choose the file") {
		t.Errorf("a program nobody chose: %s", w.Body)
	}
	rememberPicked([]string{file})
	if refused(read) {
		t.Error("the chosen file is refused")
	}
}

func TestSettingsFile(t *testing.T) {
	withSettings(t, defaultSettings())
	path := settingsPath()
	os.MkdirAll(filepath.Dir(path), 0700)

	// A damaged file is kept, not written over.
	os.WriteFile(path, []byte(`{"github_pat":"secret`), 0600)
	loadSettings()
	if err := saveSettings(); err != nil {
		t.Fatal(err)
	}
	kept, _ := filepath.Glob(strings.TrimSuffix(path, ".json") + "-damaged-*.json")
	if len(kept) != 1 {
		t.Fatalf("the damaged file is gone: %v", kept)
	}
	if b, _ := os.ReadFile(kept[0]); string(b) != `{"github_pat":"secret` {
		t.Errorf("it holds %q", b)
	}
	os.Remove(kept[0])

	// One that cannot be read is left alone, and the page is told.
	os.Remove(path)
	os.Mkdir(path, 0700)
	loadSettings()
	if w := ask(t, "POST", "/api/schedule/save", `{}`); w.Code != 500 {
		t.Errorf("a save that failed: %d %s", w.Code, w.Body)
	}
	os.Remove(path)

	loadSettings()
	if err := saveSettings(); err != nil {
		t.Fatal(err)
	}
	left, _ := filepath.Glob(filepath.Join(filepath.Dir(path), "*.tmp"))
	if len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
}

func TestListensOnThisComputerOnly(t *testing.T) {
	l, err := listenPort(freePort(t))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	for _, one := range l {
		if !thisComputer(one.Addr().String()) {
			t.Errorf("listens on %s", one.Addr())
		}
	}
	if again, err := listenPort(portOf(l)); err == nil {
		again.Close()
		t.Error("the same port was given twice")
	}
	go l.Serve(webInterface())
	resp, err := http.Get("http://" + l[0].Addr().String() + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Errorf("the page: %d", resp.StatusCode)
	}
}
