package main

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// fakeGithub is a repository o/r on the two calls publishing makes. As on the
// real one, a request that names no branch means the default one.
type fakeGithub struct {
	defaultBranch string
	files         map[string]map[string]string // branch → file → content
	branchStatus  int                          // answer to "is there a branch", 0 = the true one
}

func (g *fakeGithub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer test-token" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if b, ok := strings.CutPrefix(r.URL.Path, "/repos/o/r/branches/"); ok {
		switch {
		case g.branchStatus != 0:
			w.WriteHeader(g.branchStatus)
		case g.files[b] == nil:
			w.WriteHeader(http.StatusNotFound)
		}
		return
	}
	file, ok := strings.CutPrefix(r.URL.Path, "/repos/o/r/contents/")
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if r.Method == http.MethodGet {
		b := r.URL.Query().Get("ref")
		if b == "" {
			b = g.defaultBranch
		}
		old, ok := g.files[b][file]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"sha": "sha of " + old})
		return
	}
	var in struct{ Content, Sha, Branch string }
	json.NewDecoder(r.Body).Decode(&in)
	b := in.Branch
	if b == "" {
		b = g.defaultBranch
	}
	old, exists := g.files[b][file]
	if exists && in.Sha != "sha of "+old {
		w.WriteHeader(http.StatusConflict) // GitHub refuses an update of another version
		return
	}
	text, _ := base64.StdEncoding.DecodeString(in.Content)
	g.files[b][file] = string(text)
}

func TestPublishedFilesGoToMain(t *testing.T) {
	const link = "vless://11111111-1111-4111-8111-111111111111@203.0.113.7:443?security=tls&sni=example.com#x"
	settingsMu.Lock()
	saved := appSettings
	appSettings = defaultSettings()
	appSettings.GithubOwner, appSettings.GithubRepo, appSettings.GithubPAT = "o", "r", "test-token"
	appSettings.GithubTargets = []PublishTarget{{File: "list.txt"}}
	settingsMu.Unlock()
	app.mu.Lock()
	savedEntries := app.entries
	app.entries = []*ConfigEntry{{mu: &sync.Mutex{}, Raw: link, Protocol: "vless", Host: "203.0.113.7", Status: PingOK, Delay: 50}}
	app.mu.Unlock()
	savedAPI := githubAPI
	defer func() {
		githubAPI = savedAPI
		app.mu.Lock()
		app.entries = savedEntries
		app.mu.Unlock()
		settingsMu.Lock()
		appSettings = saved
		settingsMu.Unlock()
	}()

	type files = map[string]map[string]string
	for _, c := range []struct {
		name          string
		defaultBranch string
		files         files
		branchStatus  int
		want          string // the branch that gets the list, "" = none
	}{
		{"main is the default branch", "main", files{"main": {"list.txt": "old"}}, 0, "main"},
		{"another branch is the default one", "dev", files{"main": {"list.txt": "old"}, "dev": {"list.txt": "older"}}, 0, "main"},
		{"a new file", "dev", files{"main": {}, "dev": {"list.txt": "older"}}, 0, "main"},
		{"a repository without main", "master", files{"master": {"list.txt": "old"}}, 0, "master"},
		{"GitHub does not say whether there is a main", "dev", files{"main": {"list.txt": "old"}, "dev": {"list.txt": "older"}}, 500, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			before := map[string]string{}
			for b, f := range c.files {
				before[b] = f["list.txt"]
			}
			srv := httptest.NewServer(&fakeGithub{c.defaultBranch, c.files, c.branchStatus})
			defer srv.Close()
			githubAPI = srv.URL
			n, err := publishToGithub(0)
			if (err != nil) != (c.want == "") {
				t.Fatalf("published %d, error %v", n, err)
			}
			for b, f := range c.files {
				got := f["list.txt"]
				if b == c.want && !strings.Contains(got, "203.0.113.7") {
					t.Errorf("%s did not get the list: %q", b, got)
				}
				if b != c.want && got != before[b] {
					t.Errorf("%s was changed: %q", b, got)
				}
			}
		})
	}
}
