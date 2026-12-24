package main

import (
	"context"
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
	commits       int
	before        func() // done once, right before the first commit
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
		json.NewEncoder(w).Encode(map[string]string{"sha": gitBlobSHA(old)})
		return
	}
	var in struct{ Content, Sha, Branch string }
	json.NewDecoder(r.Body).Decode(&in)
	b := in.Branch
	if b == "" {
		b = g.defaultBranch
	}
	old, exists := g.files[b][file]
	if g.before != nil { // somebody else's commit, just ahead of this one
		change := g.before
		g.before = nil
		change()
		old = g.files[b][file]
	}
	if exists && in.Sha != gitBlobSHA(old) {
		w.WriteHeader(http.StatusConflict) // GitHub refuses an update of another version
		return
	}
	g.commits++
	text, _ := base64.StdEncoding.DecodeString(in.Content)
	g.files[b][file] = string(text)
}

// publishing sets a list of one config and the destination o/r up for a test.
func publishing(t *testing.T) {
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
	t.Cleanup(func() {
		githubAPI = savedAPI
		app.mu.Lock()
		app.entries = savedEntries
		app.mu.Unlock()
		settingsMu.Lock()
		appSettings = saved
		settingsMu.Unlock()
	})
}

func TestPublishedFilesGoToMain(t *testing.T) {
	publishing(t)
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
			srv := httptest.NewServer(&fakeGithub{defaultBranch: c.defaultBranch, files: c.files, branchStatus: c.branchStatus})
			defer srv.Close()
			githubAPI = srv.URL
			n, err := publishToGithub(context.Background(), 0)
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

// The same list again is not a commit; a commit of somebody else in between is
// no reason to lose the list.
func TestPublishOnTopOfWhatIsThere(t *testing.T) {
	publishing(t)
	g := &fakeGithub{defaultBranch: "main", files: map[string]map[string]string{"main": {"list.txt": "old"}}}
	srv := httptest.NewServer(g)
	defer srv.Close()
	githubAPI = srv.URL
	g.before = func() { g.files["main"]["list.txt"] = "somebody else's" }
	for i, want := range []int{1, 1} {
		if n, err := publishToGithub(context.Background(), 0); n != 1 || err != nil {
			t.Fatalf("published %d: %v", n, err)
		}
		if g.commits != want {
			t.Fatalf("time %d: %d commits, want %d", i+1, g.commits, want)
		}
	}
	if !strings.Contains(g.files["main"]["list.txt"], "203.0.113.7") {
		t.Fatalf("the list is not there: %q", g.files["main"]["list.txt"])
	}
}

// What the user can type into the fields is no way to another address of the
// API, and no crash.
func TestOddRepositoryNames(t *testing.T) {
	publishing(t)
	var asked []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.URL.EscapedPath())
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte(`{"message":"Not Found"}`))
	}))
	defer srv.Close()
	githubAPI = srv.URL
	settingsMu.Lock()
	appSettings.GithubOwner, appSettings.GithubRepo = "o w\x7f", "../../user"
	appSettings.GithubTargets = []PublishTarget{{File: `lists\my list?.txt`}}
	settingsMu.Unlock()
	_, err := publishToGithub(context.Background(), 0)
	if err == nil || !strings.Contains(err.Error(), "404: Not Found") {
		t.Errorf("error %v", err)
	}
	want := "/repos/o%20w%7F/..%2F..%2Fuser/contents/lists/my%20list%3F.txt"
	if len(asked) == 0 || asked[len(asked)-1] != want {
		t.Errorf("asked for %v, want %s at the end", asked, want)
	}
}

func TestGitBlobSHA(t *testing.T) {
	// git hash-object of a file with "hello\n" in it.
	if got := gitBlobSHA("hello\n"); got != "ce013625030ba8dba906f756967f9e9ca394464a" {
		t.Errorf("%s", got)
	}
}
