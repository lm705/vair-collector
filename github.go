package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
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

// githubContentsURL builds the GitHub contents API URL for one file.
func githubContentsURL(owner, repo, file string) string {
	return githubAPI + "/repos/" + owner + "/" + repo + "/contents/" + strings.TrimLeft(file, "/")
}

// githubTargetBranch is the branch to publish to: githubBranch, or "" — the
// repository's default branch — when the repository has no such branch. Any
// other answer is an error: a guess could put the files on the wrong branch.
func githubTargetBranch(owner, repo, pat string) (string, error) {
	req, err := http.NewRequest("GET", githubAPI+"/repos/"+owner+"/"+repo+"/branches/"+githubBranch, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+pat)
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
		return githubBranch, nil
	case http.StatusNotFound:
		return "", nil
	}
	return "", fmt.Errorf("GitHub branch %s: status %d", githubBranch, resp.StatusCode)
}

// githubFileSHA returns the SHA of an existing repo file on branch (needed to
// update it), or "" if it does not exist yet.
func githubFileSHA(owner, repo, branch, file, pat string) (string, error) {
	u := githubContentsURL(owner, repo, file)
	if branch != "" {
		u += "?ref=" + branch
	}
	req, _ := http.NewRequest("GET", u, nil)
	req.Header.Set("Authorization", "Bearer "+pat)
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode == 404 {
		return "", nil // file does not exist — first upload
	}
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("GitHub GET status %d", resp.StatusCode)
	}
	var result struct {
		SHA string `json:"sha"`
	}
	if err = json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return "", err
	}
	return result.SHA, nil
}

// putGithubFile creates/updates one file on branch ("" = the default one) with
// the given text.
func putGithubFile(owner, repo, branch, file, pat, text string, count int) error {
	sha, err := githubFileSHA(owner, repo, branch, file, pat)
	if err != nil {
		return fmt.Errorf("get SHA: %w", err)
	}
	body := map[string]interface{}{
		"message": fmt.Sprintf("auto: update %s (%d configs)", file, count),
		"content": base64.StdEncoding.EncodeToString([]byte(text)),
	}
	if sha != "" {
		body["sha"] = sha
	}
	if branch != "" {
		body["branch"] = branch
	}
	bodyBytes, _ := json.Marshal(body)
	req, _ := http.NewRequest("PUT", githubContentsURL(owner, repo, file), strings.NewReader(string(bodyBytes)))
	req.Header.Set("Authorization", "Bearer "+pat)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("PUT: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 && resp.StatusCode != 201 {
		b, _ := io.ReadAll(resp.Body)
		msg := string(b)
		if len(msg) > 200 {
			msg = msg[:200]
		}
		return fmt.Errorf("GitHub PUT status %d: %s", resp.StatusCode, msg)
	}
	return nil
}

// renderPublishConfigs selects, dedups, renames and sorts the configs for one
// output file and returns the final text plus the config count. minSpeedMBps > 0
// keeps only fast-enough SpeedOK configs; 0 keeps every PingOK config. protoSet
// (nil = all) restricts to a protocol subset. Sorted by name, Russia last.
func renderPublishConfigs(minSpeedMBps float64, protoSet map[string]bool) (string, int, error) {
	app.mu.RLock()
	ents := make([]*ConfigEntry, len(app.entries))
	copy(ents, app.entries)
	app.mu.RUnlock()

	var toPublish []ConfigEntry
	for _, e := range ents {
		s := e.snap()
		if protoSet != nil && !protoSet[s.Protocol] {
			continue
		}
		if minSpeedMBps > 0 {
			if s.SpeedStatus == SpeedOK && s.SpeedMBps >= minSpeedMBps {
				toPublish = append(toPublish, s)
			}
		} else {
			if s.Status == PingOK && s.Delay > 0 {
				toPublish = append(toPublish, s)
			}
		}
	}

	type namedConfig struct {
		renamed string
		name    string
	}
	seen := make(map[string]struct{})
	var named []namedConfig
	for _, e := range toPublish {
		// Canonical dedup: same server+params collapse regardless of param order.
		key := canonicalKey(e.Raw)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}

		r := geoRenameRaw(e.Raw, e.ExitIP, isSrcCIDR(e.SrcIdx))
		n := r
		if idx := strings.LastIndex(r, "#"); idx >= 0 {
			n = urlDecode(r[idx+1:])
		}
		named = append(named, namedConfig{renamed: r, name: n})
	}

	sort.SliceStable(named, func(i, j int) bool {
		iRU := strings.Contains(named[i].name, "Russia")
		jRU := strings.Contains(named[j].name, "Russia")
		if iRU != jRU {
			return !iRU // Russia → to the end
		}
		return named[i].name < named[j].name
	})

	if len(named) == 0 {
		if minSpeedMBps > 0 {
			return "", 0, fmt.Errorf("no configs with speed ≥ %.1f MB/s", minSpeedMBps)
		}
		return "", 0, fmt.Errorf("no alive configs to publish")
	}

	var sb strings.Builder
	for _, nc := range named {
		sb.WriteString(nc.renamed)
		sb.WriteByte('\n')
	}
	return sb.String(), len(named), nil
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
		text, count, err := renderPublishConfigs(minSpeedMBps, protoSetOf(t.Protocols))
		if err != nil {
			errs = append(errs, path+": "+err.Error())
			continue
		}
		if err := os.WriteFile(path, []byte(text), 0644); err != nil {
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
func publishToGithub(minSpeedMBps float64) (int, error) {
	owner, repo, pat := currentGithubOwner(), currentGithubRepo(), currentGithubPAT()
	if owner == "" || repo == "" || pat == "" {
		return 0, fmt.Errorf("GitHub not configured (set owner/repo and PAT in Auto Run)")
	}
	branch, err := githubTargetBranch(owner, repo, pat)
	if err != nil {
		return 0, err
	}
	var total int
	var errs []string
	for _, t := range githubTargets() {
		file := strings.TrimSpace(t.File)
		if file == "" {
			continue
		}
		text, count, err := renderPublishConfigs(minSpeedMBps, protoSetOf(t.Protocols))
		if err != nil {
			errs = append(errs, file+": "+err.Error())
			continue
		}
		if err := putGithubFile(owner, repo, branch, file, pat, text, count); err != nil {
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

// SchedConfig holds the automatic schedule settings.
