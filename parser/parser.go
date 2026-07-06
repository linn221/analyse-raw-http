package parser

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/linn221/analyse_raw_http/types"
)

var counterPrefix = regexp.MustCompile(`^(\d+)\.`)

type fileGroup struct {
	counter string
	req     string
	res     string
	file    string
}

func ParseDirectory(dir string) ([]types.HttpVisit, error) {
	groups, err := groupFiles(dir)
	if err != nil {
		return nil, err
	}

	counters := make([]string, 0, len(groups))
	for c := range groups {
		counters = append(counters, c)
	}
	sort.Slice(counters, func(i, j int) bool {
		a, _ := strconv.Atoi(counters[i])
		b, _ := strconv.Atoi(counters[j])
		return a < b
	})

	visits := make([]types.HttpVisit, 0, len(counters))
	for _, counter := range counters {
		g := groups[counter]
		visit, err := parseGroup(dir, counter, g)
		if err != nil {
			return nil, fmt.Errorf("parse group %s: %w", counter, err)
		}
		visits = append(visits, visit)
	}
	return visits, nil
}

func groupFiles(dir string) (map[string]*fileGroup, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}

	groups := make(map[string]*fileGroup)
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		m := counterPrefix.FindStringSubmatch(name)
		if m == nil {
			continue
		}
		counter := m[1]
		g, ok := groups[counter]
		if !ok {
			g = &fileGroup{counter: counter}
			groups[counter] = g
		}

		switch {
		case strings.HasSuffix(name, ".req.txt"):
			g.req = name
		case strings.HasSuffix(name, ".res.txt"):
			g.res = name
		default:
			if g.file == "" || preferFile(name, g.file) {
				g.file = name
			}
		}
	}
	return groups, nil
}

func preferFile(candidate, current string) bool {
	extOrder := map[string]int{
		".html": 0, ".htm": 0,
		".js": 1,
		".css": 2,
		".json": 3,
	}
	ext := strings.ToLower(filepath.Ext(candidate))
	curExt := strings.ToLower(filepath.Ext(current))
	cRank, okC := extOrder[ext]
	curRank, okCur := extOrder[curExt]
	if okC && okCur {
		return cRank < curRank
	}
	if okC {
		return true
	}
	return false
}

func parseGroup(dir, counter string, g *fileGroup) (types.HttpVisit, error) {
	visit := types.HttpVisit{
		RawRequest:  g.req,
		RawResponse: g.res,
		File:        g.file,
		QueryMap:    map[string]string{},
		FormMap:     map[string]string{},
	}

	if g.req != "" {
		reqData, err := os.ReadFile(filepath.Join(dir, g.req))
		if err != nil {
			return visit, err
		}
		if err := parseRequest(reqData, &visit); err != nil {
			return visit, err
		}
	}

	if g.res != "" {
		resData, err := os.ReadFile(filepath.Join(dir, g.res))
		if err != nil {
			return visit, err
		}
		if err := parseResponse(resData, &visit); err != nil {
			return visit, err
		}
	}

	if visit.Hash == "" && g.file != "" {
		body, err := os.ReadFile(filepath.Join(dir, g.file))
		if err != nil {
			return visit, err
		}
		visit.Hash = hashBody(body)
		if visit.Length == "" {
			visit.Length = strconv.Itoa(len(body))
		}
	}

	return visit, nil
}

func parseRequest(data []byte, visit *types.HttpVisit) error {
	req, body, err := splitHTTPMessage(data)
	if err != nil {
		return err
	}

	firstLine := req.Header.Get(":first-line")
	if firstLine == "" {
		lines := strings.Split(string(data), "\n")
		if len(lines) > 0 {
			firstLine = strings.TrimSpace(lines[0])
		}
	}

	method, path, err := parseRequestLine(firstLine)
	if err != nil {
		return err
	}
	visit.Method = method

	host := req.Header.Get("Host")
	scheme := "https"
	if strings.Contains(host, "push.services") || strings.HasPrefix(path, "ws") {
		scheme = "https"
	}
	visit.Url = buildURL(scheme, host, path)

	if idx := strings.Index(path, "?"); idx >= 0 {
		visit.QueryStr = path[idx+1:]
		visit.QueryMap = parseQueryString(visit.QueryStr)
	}

	contentType := req.Header.Get("Content-Type")
	if len(body) > 0 {
		switch {
		case strings.HasPrefix(contentType, "multipart/form-data"):
			formData, formMap, err := parseMultipartForm(contentType, body)
			if err == nil {
				visit.FormData = formData
				visit.FormMap = formMap
			}
		case strings.HasPrefix(contentType, "application/x-www-form-urlencoded"):
			visit.FormData = string(body)
			visit.FormMap = parseQueryString(visit.FormData)
		case strings.HasPrefix(contentType, "application/json") || looksLikeJSON(body):
			visit.Body = strings.TrimSpace(string(body))
		default:
			trimmed := strings.TrimSpace(string(body))
			if looksLikeJSON([]byte(trimmed)) {
				visit.Body = trimmed
			} else if strings.Contains(contentType, "form") || strings.Contains(trimmed, "Content-Disposition: form-data") {
				formData, formMap, err := parseMultipartForm(contentType, body)
				if err == nil && len(formMap) > 0 {
					visit.FormData = formData
					visit.FormMap = formMap
				}
			}
		}
	}

	visit.Curl = buildCurl(method, visit.Url, req.Header, body)

	return nil
}

func parseResponse(data []byte, visit *types.HttpVisit) error {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil
	}

	res, body, err := splitHTTPMessage(data)
	if err != nil {
		return err
	}

	statusLine := res.Header.Get(":first-line")
	if statusLine == "" {
		lines := strings.Split(string(data), "\n")
		if len(lines) > 0 {
			statusLine = strings.TrimSpace(lines[0])
		}
	}
	visit.Status = parseStatusCode(statusLine)

	ct := res.Header.Get("Content-Type")
	if ct != "" {
		visit.ContentType = strings.TrimSpace(strings.Split(ct, ";")[0])
	}
	if cl := res.Header.Get("Content-Length"); cl != "" {
		visit.Length = cl
	} else if len(body) > 0 {
		visit.Length = strconv.Itoa(len(body))
	}

	if len(body) > 0 {
		visit.Hash = hashBody(body)
	}

	return nil
}

func splitHTTPMessage(data []byte) (*http.Request, []byte, error) {
	reader := bufio.NewReader(bytes.NewReader(data))
	tp := textproto.NewReader(reader)

	line, err := tp.ReadLine()
	if err != nil {
		return nil, nil, err
	}

	mimeHeader := make(textproto.MIMEHeader)
	for {
		hline, err := tp.ReadLine()
		if err != nil {
			return nil, nil, err
		}
		if hline == "" {
			break
		}
		colon := strings.Index(hline, ":")
		if colon < 0 {
			continue
		}
		key := strings.TrimSpace(hline[:colon])
		val := strings.TrimSpace(hline[colon+1:])
		mimeHeader.Add(key, val)
	}

	body, err := io.ReadAll(reader)
	if err != nil {
		return nil, nil, err
	}

	req, _ := http.NewRequest(http.MethodGet, "http://localhost/", nil)
	req.Header = http.Header(mimeHeader)
	req.Header.Set(":first-line", line)
	return req, body, nil
}

func parseRequestLine(line string) (method, path string, err error) {
	parts := strings.Fields(line)
	if len(parts) < 2 {
		return "", "", fmt.Errorf("invalid request line: %q", line)
	}
	return parts[0], parts[1], nil
}

func parseStatusCode(line string) int {
	parts := strings.Fields(line)
	if len(parts) < 2 {
		return 0
	}
	code, _ := strconv.Atoi(parts[1])
	return code
}

func buildURL(scheme, host, path string) string {
	if host == "" {
		return path
	}
	if strings.HasPrefix(path, "http://") || strings.HasPrefix(path, "https://") {
		return path
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return fmt.Sprintf("%s://%s%s", scheme, host, path)
}

func parseQueryString(qs string) map[string]string {
	out := make(map[string]string)
	if qs == "" {
		return out
	}
	values, err := url.ParseQuery(qs)
	if err != nil {
		parts := strings.Split(qs, "&")
		for _, part := range parts {
			if part == "" {
				continue
			}
			if idx := strings.Index(part, "="); idx >= 0 {
				out[part[:idx]] = part[idx+1:]
			} else {
				out[part] = ""
			}
		}
		return out
	}
	for k, vs := range values {
		if len(vs) > 0 {
			out[k] = vs[0]
		} else {
			out[k] = ""
		}
	}
	return out
}

func parseMultipartForm(contentType string, body []byte) (string, map[string]string, error) {
	_, params, err := mime.ParseMediaType(contentType)
	if err != nil {
		return "", nil, err
	}
	boundary, ok := params["boundary"]
	if !ok {
		return "", nil, fmt.Errorf("missing multipart boundary")
	}

	reader := multipart.NewReader(bytes.NewReader(body), boundary)
	formMap := make(map[string]string)
	var parts []string

	for {
		part, err := reader.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", nil, err
		}
		name := part.FormName()
		if name == "" {
			continue
		}
		valueBytes, err := io.ReadAll(part)
		if err != nil {
			return "", nil, err
		}
		value := string(valueBytes)
		formMap[name] = value
		parts = append(parts, fmt.Sprintf("%s=%s", name, value))
	}

	return strings.Join(parts, "&"), formMap, nil
}

func looksLikeJSON(body []byte) bool {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return false
	}
	return trimmed[0] == '{' || trimmed[0] == '['
}

func hashBody(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:8])
}
