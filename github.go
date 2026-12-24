package main

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ─────────────────────────────────────────────────────────────────────────────
// GitHub auto-publish (runs after each scheduled test cycle).
//
// The publish destination (owner / repo / file) and the access token are NOT
// hardcoded — they live in the local settings file (vair-collector-settings.json)
// and are configured from the UI (Auto Run -> GitHub). These built-in defaults
// are empty so the published source ships without any personal data.
// ─────────────────────────────────────────────────────────────────────────────

const (
	githubOwner = ""
	githubRepo  = ""
	githubFile  = "alive.txt"
	githubPAT   = ""

	// githubBranch is the branch the files are written to. Named in every
	// request: without a name GitHub writes to the repository's default branch,
	// and that one can be changed to a branch nobody downloads the files from.
	githubBranch = "main"
)

// githubAPI is the API's address; the tests put a server of their own here.
var githubAPI = "https://api.github.com"

// githubTarget is where the files go: one branch of one repository.
type githubTarget struct {
	owner, repo, pat string
	branch           string // "" = the repository's default one
}

// githubError is an answer other than a good one.
type githubError struct {
	status int
	text   string
}

func (e githubError) Error() string {
	if e.text == "" {
		return fmt.Sprintf("GitHub answered with status %d", e.status)
	}
	return fmt.Sprintf("GitHub answered with status %d: %s", e.status, e.text)
}

// githubStatus is the status of a githubError, 0 for any other error.
func githubStatus(err error) int {
	var e githubError
	errors.As(err, &e)
	return e.status
}

// call asks the API about the repository. path is what follows its name; the
// answer is put into out (nil = not needed).
func (g githubTarget) call(ctx context.Context, method, path string, body, out interface{}) error {
	var send io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return err
		}
		send = bytes.NewReader(data)
	}
	// The limit is for a published list on a slow line; without one a request
	// that gets no answer would hold Auto Run for good.
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	u := githubAPI + "/repos/" + url.PathEscape(g.owner) + "/" + url.PathEscape(g.repo) + "/" + path
	req, err := http.NewRequestWithContext(ctx, method, u, send)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+g.pat)
	req.Header.Set("Accept", "application/vnd.github+json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	answer, err := readAtMost(resp.Body, 8<<20)
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		var said struct{ Message string }
		json.Unmarshal(answer, &said)
		return githubError{resp.StatusCode, cut(said.Message, 200)}
	}
	if err != nil || out == nil {
		return err
	}
	return json.Unmarshal(answer, out)
}

// findBranch picks the branch to publish to: githubBranch, or the repository's
// default one when it has no such branch. Any other answer is an error: a guess
// could put the files on the wrong branch.
func (g *githubTarget) findBranch(ctx context.Context) error {
	err := g.call(ctx, "GET", "branches/"+githubBranch, nil, nil)
	switch {
	case err == nil:
		g.branch = githubBranch
	case githubStatus(err) != http.StatusNotFound:
		return fmt.Errorf("branch %s: %w", githubBranch, err)
	}
	return nil
}

// fileSHA is the hash of a file in the repository, "" when there is none.
func (g githubTarget) fileSHA(ctx context.Context, path string) (string, error) {
	if g.branch != "" {
		path += "?ref=" + url.QueryEscape(g.branch)
	}
	var file struct{ SHA string }
	err := g.call(ctx, "GET", path, nil, &file)
	if githubStatus(err) == http.StatusNotFound {
		return "", nil
	}
	return file.SHA, err
}

// put creates or updates one file. A file that says the same already is left as
// it is: a commit for nothing would only be one more in the history.
func (g githubTarget) put(ctx context.Context, file, text string, count int) error {
	var parts []string
	for _, p := range strings.Split(strings.ReplaceAll(file, `\`, "/"), "/") {
		if p != "" {
			parts = append(parts, url.PathEscape(p))
		}
	}
	path := "contents/" + strings.Join(parts, "/")
	body := map[string]interface{}{
		"message": fmt.Sprintf("auto: update %s (%d configs)", file, count),
		"content": base64.StdEncoding.EncodeToString([]byte(text)),
	}
	if g.branch != "" {
		body["branch"] = g.branch
	}
	for try := 0; ; try++ {
		sha, err := g.fileSHA(ctx, path)
		if err != nil {
			return err
		}
		if sha == gitBlobSHA(text) {
			return nil
		}
		if sha != "" {
			body["sha"] = sha
		}
		err = g.call(ctx, "PUT", path, body, nil)
		// Somebody else's commit came in between: once more, on top of it.
		if githubStatus(err) != http.StatusConflict || try > 0 {
			return err
		}
	}
}

// gitBlobSHA is the hash git gives a file of this text.
func gitBlobSHA(text string) string {
	h := sha1.New()
	fmt.Fprintf(h, "blob %d\x00%s", len(text), text)
	return hex.EncodeToString(h.Sum(nil))
}

// saveConfigsToFile writes each local target's protocol-filtered configs to its
// file. Returns the total configs written and a combined error (targets are
// independent — one failing/empty file doesn't stop the rest).
func saveConfigsToFile(targets []PublishTarget, minSpeedMBps float64) (int, error) {
	var total int
	var errs []string
	for _, t := range targets {
		path := strings.TrimSpace(t.File)
		if path == "" {
			continue
		}
		text, count, err := renderTarget(t, minSpeedMBps)
		if err != nil {
			errs = append(errs, path+": "+err.Error())
			continue
		}
		if err := replaceFile(path, []byte(text), 0644); err != nil {
			errs = append(errs, path+": "+err.Error())
			continue
		}
		total += count
	}
	if len(errs) > 0 {
		return total, fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return total, nil
}

// publishToGithub uploads each GitHub target's protocol-filtered configs to its
// file in owner/repo. Returns the total configs published and a combined error.
func publishToGithub(ctx context.Context, minSpeedMBps float64) (int, error) {
	to := githubTarget{owner: currentGithubOwner(), repo: currentGithubRepo(), pat: currentGithubPAT()}
	if to.owner == "" || to.repo == "" || to.pat == "" {
		return 0, fmt.Errorf("GitHub not configured (set owner/repo and PAT in Auto Run)")
	}
	if err := to.findBranch(ctx); err != nil {
		return 0, err
	}
	var total int
	var errs []string
	for _, t := range githubTargets() {
		file := strings.TrimSpace(t.File)
		if file == "" {
			continue
		}
		text, count, err := renderTarget(t, minSpeedMBps)
		if err == nil {
			err = to.put(ctx, file, text, count)
		}
		if err != nil {
			errs = append(errs, file+": "+err.Error())
			continue
		}
		total += count
	}
	if len(errs) > 0 {
		return total, fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return total, nil
}
