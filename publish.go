package main

// publish.go — the list of configs as it goes out: which ones, under what
// names, in what order. One path for everything that shows or writes it —
// GitHub, local files, the two exports, the Rename tab — so that the tab shows
// what will be published.

import (
	"fmt"
	"sort"
	"strings"
)

// outConfig is a config ready to go out: its link with the new name in it.
type outConfig struct {
	ConfigEntry
	Link    string
	NewName string
}

// passedTests picks the configs fit to go out: with minSpeedMBps > 0 those
// measured at that speed or faster, otherwise every one that answered the
// ping. protoSet (nil = all) restricts to a protocol subset.
func passedTests(ents []ConfigEntry, minSpeedMBps float64, protoSet map[string]bool) []ConfigEntry {
	var out []ConfigEntry
	for _, s := range ents {
		if protoSet != nil && !protoSet[s.Protocol] {
			continue
		}
		if minSpeedMBps > 0 {
			if s.SpeedStatus == SpeedOK && s.SpeedMBps >= minSpeedMBps {
				out = append(out, s)
			}
		} else if s.Status == PingOK && s.Delay >= 0 {
			out = append(out, s)
		}
	}
	return out
}

// namedForOutput drops duplicates, names the configs (geo.go; their own names
// with renaming off) and puts them in order: by name, Russia last, and under
// one name the fastest first.
func namedForOutput(ents []ConfigEntry, srcs []*SourceEntry) []outConfig {
	rename := geo != nil && geo.hasDB() && renameEnabled()
	nodes := make([]*Node, 0, len(ents))
	kept := make([]ConfigEntry, 0, len(ents))
	seen := make(map[string]struct{}, len(ents))
	var hosts []string
	for _, e := range ents {
		n, _ := parseNode(e.Raw)
		key := canonicalKeyNode(n)
		if n == nil {
			key = canonicalKey(e.Raw)
		}
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		kept, nodes = append(kept, e), append(nodes, n)
		if n != nil {
			hosts = append(hosts, n.Host)
		}
	}
	if rename {
		geo.resolveHosts(hosts)
	}
	out := make([]outConfig, 0, len(kept))
	for i, e := range kept {
		o := outConfig{ConfigEntry: e, Link: e.Raw, NewName: e.Name}
		if n := nodes[i]; n != nil {
			o.NewName = n.Name
			if rename {
				if name, ok := geo.NameFor(n, e.ExitIP, sourceIsCIDR(srcs, e.SrcIdx)); ok {
					o.Link, o.NewName = renameLink(e.Raw, name), name
				}
			}
		}
		out = append(out, o)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := &out[i], &out[j]
		if ar, br := strings.Contains(a.NewName, "Russia"), strings.Contains(b.NewName, "Russia"); ar != br {
			return !ar // Russia → to the end
		}
		if a.NewName != b.NewName {
			return a.NewName < b.NewName
		}
		if a.SpeedMBps != b.SpeedMBps {
			return a.SpeedMBps > b.SpeedMBps
		}
		return a.Delay < b.Delay
	})
	return out
}

// sourceIsCIDR reports whether a config came from a CIDR source: the source's
// address says so.
func sourceIsCIDR(srcs []*SourceEntry, idx int) bool {
	return idx >= 0 && idx < len(srcs) && srcs[idx] != nil && strings.Contains(strings.ToUpper(srcs[idx].URL), "CIDR")
}

// liveResults is a copy of the current results and the sources they came from.
func liveResults() ([]ConfigEntry, []*SourceEntry) {
	app.mu.RLock()
	ents := append([]*ConfigEntry(nil), app.entries...)
	srcs := append([]*SourceEntry(nil), app.sources...)
	app.mu.RUnlock()
	snaps := make([]ConfigEntry, len(ents))
	for i, e := range ents {
		snaps[i] = e.snap()
	}
	return snaps, srcs
}

// linksText is one link a line.
func linksText(list []outConfig) string {
	var sb strings.Builder
	for _, o := range list {
		sb.WriteString(o.Link)
		sb.WriteByte('\n')
	}
	return sb.String()
}

// renderTarget is the text of one published file and how many configs are in
// it; an error when there is nothing to put there.
func renderTarget(t PublishTarget, minSpeedMBps float64) (string, int, error) {
	ents, srcs := liveResults()
	list := namedForOutput(passedTests(ents, minSpeedMBps, protoSetOf(t.Protocols)), srcs)
	if len(list) == 0 {
		if minSpeedMBps > 0 {
			return "", 0, fmt.Errorf("no configs with speed ≥ %.1f MB/s", minSpeedMBps)
		}
		return "", 0, fmt.Errorf("no alive configs to publish")
	}
	return titleComment(t.Title) + linksText(list), len(list), nil
}

// titleComment is the first line of a published file: the name a client gives
// the subscription ("# profile-title: …", read by Vair, Hiddify, Happ,
// v2RayTun…). "" for no title.
func titleComment(title string) string {
	if title = strings.Join(strings.Fields(title), " "); title == "" {
		return ""
	}
	return "# profile-title: " + title + "\n"
}
