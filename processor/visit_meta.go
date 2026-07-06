package processor

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/linn221/analyse_raw_http/types"
)

func VisitHTTPMeta(rawDir string, v *types.HttpVisit) (requestHeaders, responseHeaders, cookies map[string]string) {
	requestHeaders = map[string]string{}
	responseHeaders = map[string]string{}
	cookies = map[string]string{}

	if v.RawRequest != "" {
		if data, err := os.ReadFile(filepath.Join(rawDir, v.RawRequest)); err == nil {
			h, c := headersWithoutCookies(parseRawHeaders(data))
			requestHeaders = h
			mergeCookies(cookies, c)
		}
	}
	if v.RawResponse != "" {
		if data, err := os.ReadFile(filepath.Join(rawDir, v.RawResponse)); err == nil {
			h, c := headersWithoutCookies(parseRawHeaders(data))
			responseHeaders = h
			mergeCookies(cookies, c)
		}
	}
	return requestHeaders, responseHeaders, cookies
}

func headersWithoutCookies(all map[string]string) (headers, cookies map[string]string) {
	headers = map[string]string{}
	cookies = map[string]string{}
	for name, value := range all {
		lower := strings.ToLower(name)
		if lower == "cookie" || lower == "set-cookie" {
			extractCookies(cookies, value)
			continue
		}
		headers[name] = value
	}
	return headers, cookies
}

func extractCookies(out map[string]string, headerValue string) {
	for _, part := range splitCookieHeader(headerValue) {
		cname, cval := splitCookiePair(part)
		if cname == "" {
			continue
		}
		out[cname] = cval
	}
}

func mergeCookies(dst, src map[string]string) {
	for k, v := range src {
		dst[k] = v
	}
}
