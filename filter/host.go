package filter

import (
	"net/url"
	"path/filepath"
	"strings"

	"github.com/linn221/analyse_raw_http/types"
)

func VisitsByHost(visits []types.HttpVisit, patterns []string) []types.HttpVisit {
	if len(patterns) == 0 {
		return visits
	}

	out := make([]types.HttpVisit, 0, len(visits))
	for i := range visits {
		host := hostFromURL(visits[i].Url)
		if host == "" {
			continue
		}
		if matchesAnyHost(host, patterns) {
			out = append(out, visits[i])
		}
	}
	return out
}

func hostFromURL(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

func matchesAnyHost(host string, patterns []string) bool {
	for _, pattern := range patterns {
		if matchHost(host, pattern) {
			return true
		}
	}
	return false
}

func matchHost(host, pattern string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	pattern = strings.ToLower(strings.TrimSpace(pattern))
	if pattern == "" {
		return false
	}

	if strings.HasPrefix(pattern, "*.") {
		suffix := pattern[1:]
		base := suffix[1:]
		return host == base || strings.HasSuffix(host, suffix)
	}

	if ok, _ := filepath.Match(pattern, host); ok {
		return true
	}
	return host == pattern
}
