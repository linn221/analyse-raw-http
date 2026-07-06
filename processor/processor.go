package processor

import (
	"bufio"
	"bytes"
	"net/textproto"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/linn221/analyse_raw_http/types"
)

var commonHeaders = map[string]struct{}{
	"host": {}, "user-agent": {}, "accept": {}, "accept-language": {},
	"accept-encoding": {}, "connection": {}, "referer": {}, "cookie": {},
	"content-type": {}, "content-length": {}, "origin": {},
	"upgrade-insecure-requests": {}, "sec-fetch-dest": {}, "sec-fetch-mode": {},
	"sec-fetch-site": {}, "sec-fetch-user": {}, "sec-websocket-version": {},
	"sec-websocket-protocol": {}, "sec-websocket-key": {}, "cache-control": {},
	"pragma": {}, "priority": {}, "upgrade": {}, "transfer-encoding": {},
	"date": {}, "server": {}, "expires": {}, "set-cookie": {}, "vary": {},
	"keep-alive": {}, "content-encoding": {}, "authorization": {},
	"accept-charset": {}, "te": {}, "if-modified-since": {}, "if-none-match": {},
	"range": {}, "location": {}, "etag": {}, "last-modified": {},
}

func Process(visits []types.HttpVisit, rawDir string) types.Result {
	result := types.Result{
		AllVisits: visits,
	}

	urlSet := make(map[string]struct{})
	queryFields := make(map[string]*types.FieldData)
	formFields := make(map[string]*types.FieldData)
	jsonFields := make(map[string]*types.FieldData)
	headerFields := make(map[string]*types.FieldData)
	cookieFields := make(map[string]*types.FieldData)

	for i := range visits {
		v := &visits[i]
		visitKey := visitID(v)

		if v.Url != "" {
			urlSet[v.Url] = struct{}{}
		}

		for name, value := range v.QueryMap {
			addFinding(queryFields, name, value, visitKey, v)
		}

		for name, value := range v.FormMap {
			addFinding(formFields, name, value, visitKey, v)
		}

		if v.Body != "" {
			addFinding(jsonFields, "body", v.Body, visitKey, v)
		}

		if v.RawRequest != "" {
			collectHeaders(filepath.Join(rawDir, v.RawRequest), headerFields, visitKey, v)
			collectCookies(filepath.Join(rawDir, v.RawRequest), cookieFields, visitKey, v)
		}
		if v.RawResponse != "" {
			collectHeaders(filepath.Join(rawDir, v.RawResponse), headerFields, visitKey, v)
			collectCookies(filepath.Join(rawDir, v.RawResponse), cookieFields, visitKey, v)
		}

		categorizeVisit(v, &result)
	}

	result.Urls = sortedKeys(urlSet)
	result.Queries = sortedFieldData(queryFields)
	result.FormInputs = sortedFieldData(formFields)
	result.JsonBodies = sortedFieldData(jsonFields)
	result.Headers = sortedFieldData(headerFields)
	result.Cookies = sortedFieldData(cookieFields)

	return result
}

func visitID(v *types.HttpVisit) string {
	if v.RawRequest != "" {
		return strings.TrimSuffix(v.RawRequest, ".req.txt")
	}
	if v.RawResponse != "" {
		return strings.TrimSuffix(v.RawResponse, ".res.txt")
	}
	return v.File
}

func addFinding(fields map[string]*types.FieldData, name, value, visitKey string, visit *types.HttpVisit) {
	fd, ok := fields[name]
	if !ok {
		fd = &types.FieldData{
			Name:    name,
			Finding: make(map[string]types.HttpVisit),
		}
		fields[name] = fd
	}

	if !contains(fd.Findings, value) {
		fd.Findings = append(fd.Findings, value)
		fd.FindingCount++
	}
	fd.Finding[value+"\x00"+visitKey] = *visit
}

func contains(list []string, item string) bool {
	for _, v := range list {
		if v == item {
			return true
		}
	}
	return false
}

func collectHeaders(path string, fields map[string]*types.FieldData, visitKey string, visit *types.HttpVisit) {
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	headers := parseRawHeaders(data)
	for name, value := range headers {
		lower := strings.ToLower(name)
		if _, common := commonHeaders[lower]; common {
			continue
		}
		addFinding(fields, name, value, visitKey, visit)
	}
}

func 	collectCookies(path string, fields map[string]*types.FieldData, visitKey string, visit *types.HttpVisit) {
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	_, cookies := headersWithoutCookies(parseRawHeaders(data))
	for cname, cval := range cookies {
		addFinding(fields, cname, cval, visitKey, visit)
	}
}

func parseRawHeaders(data []byte) map[string]string {
	reader := bufio.NewReader(bytes.NewReader(data))
	tp := textproto.NewReader(reader)

	if _, err := tp.ReadLine(); err != nil {
		return nil
	}

	out := make(map[string]string)
	for {
		line, err := tp.ReadLine()
		if err != nil || line == "" {
			break
		}
		colon := strings.Index(line, ":")
		if colon < 0 {
			continue
		}
		key := strings.TrimSpace(line[:colon])
		val := strings.TrimSpace(line[colon+1:])
		out[key] = val
	}
	return out
}

func splitCookieHeader(value string) []string {
	var parts []string
	var current strings.Builder
	inQuotes := false
	for i := 0; i < len(value); i++ {
		ch := value[i]
		if ch == '"' {
			inQuotes = !inQuotes
			current.WriteByte(ch)
			continue
		}
		if ch == ',' && !inQuotes {
			parts = append(parts, strings.TrimSpace(current.String()))
			current.Reset()
			continue
		}
		current.WriteByte(ch)
	}
	if current.Len() > 0 {
		parts = append(parts, strings.TrimSpace(current.String()))
	}
	return parts
}

func splitCookiePair(part string) (string, string) {
	if idx := strings.Index(part, ";"); idx >= 0 {
		part = part[:idx]
	}
	part = strings.TrimSpace(part)
	idx := strings.Index(part, "=")
	if idx < 0 {
		return part, ""
	}
	return strings.TrimSpace(part[:idx]), strings.TrimSpace(part[idx+1:])
}

func categorizeVisit(v *types.HttpVisit, result *types.Result) {
	ext := strings.ToLower(filepath.Ext(v.File))
	ct := strings.ToLower(v.ContentType)

	switch {
	case ext == ".js" || strings.Contains(ct, "javascript"):
		result.JsUrls = append(result.JsUrls, *v)
	case ext == ".html" || ext == ".htm" || strings.Contains(ct, "text/html"):
		result.HtmlUrls = append(result.HtmlUrls, *v)
	case ext == ".json" || strings.Contains(ct, "json") || v.Body != "":
		result.JsonUrls = append(result.JsonUrls, *v)
	}
}

func sortedKeys(set map[string]struct{}) []string {
	keys := make([]string, 0, len(set))
	for k := range set {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func sortedFieldData(fields map[string]*types.FieldData) []types.FieldData {
	out := make([]types.FieldData, 0, len(fields))
	for _, fd := range fields {
		sort.Strings(fd.Findings)
		out = append(out, *fd)
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].FindingCount != out[j].FindingCount {
			return out[i].FindingCount > out[j].FindingCount
		}
		return out[i].Name < out[j].Name
	})

	return out
}
