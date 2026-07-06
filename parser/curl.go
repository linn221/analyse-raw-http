package parser

import (
	"bytes"
	"io"
	"net/http"
	"strings"

	"github.com/moul/http2curl"
)

func buildCurl(method, targetURL string, headers http.Header, body []byte) string {
	if method == "" || targetURL == "" {
		return ""
	}

	var bodyReader io.Reader = http.NoBody
	if len(body) > 0 {
		bodyReader = bytes.NewReader(body)
	}

	req, err := http.NewRequest(method, targetURL, bodyReader)
	if err != nil {
		return ""
	}

	for key, vals := range headers {
		if strings.EqualFold(key, ":first-line") {
			continue
		}
		for _, val := range vals {
			req.Header.Add(key, val)
		}
	}

	cmd, err := http2curl.GetCurlCommand(req)
	if err != nil {
		return ""
	}
	return cmd.String()
}
