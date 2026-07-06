package generator

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"sort"
	"strings"

	"github.com/linn221/analyse_raw_http/processor"
	"github.com/linn221/analyse_raw_http/types"
)

const dataPlaceholder = "__ANALYSIS_DATA__"
const sitemapDataPlaceholder = "__SITEMAP_DATA__"

type exportData struct {
	Visits      map[string]visitExport `json:"visits"`
	Urls        []string               `json:"urls"`
	Cookies     []fieldExport          `json:"cookies"`
	Queries     []fieldExport          `json:"queries"`
	FormInputs  []fieldExport          `json:"formInputs"`
	JsonBodies  []fieldExport          `json:"jsonBodies"`
	Headers     []fieldExport          `json:"headers"`
	JsUrls      []string               `json:"jsUrls"`
	HtmlUrls    []string               `json:"htmlUrls"`
	JsonUrls    []string               `json:"jsonUrls"`
	AllVisitIDs []string               `json:"allVisitIds"`
}

type visitExport struct {
	ID          string            `json:"id"`
	Url         string            `json:"url"`
	QueryStr    string            `json:"queryStr"`
	QueryMap    map[string]string `json:"queryMap"`
	FormData    string            `json:"formData"`
	FormMap     map[string]string `json:"formMap"`
	Body        string            `json:"body"`
	Method      string            `json:"method"`
	Status      int               `json:"status"`
	ContentType string            `json:"contentType"`
	Length      string            `json:"length"`
	Hash        string            `json:"hash"`
	Curl        string            `json:"curl"`
	RawRequest      string            `json:"rawRequest"`
	RawResponse     string            `json:"rawResponse"`
	File            string            `json:"file"`
	RequestHeaders  map[string]string `json:"requestHeaders"`
	ResponseHeaders map[string]string `json:"responseHeaders"`
	Cookies         map[string]string `json:"cookies"`
}

type fieldExport struct {
	Name         string          `json:"name"`
	Findings     []findingExport `json:"findings"`
	FindingCount int             `json:"findingCount"`
}

type findingExport struct {
	Value    string   `json:"value"`
	VisitIDs []string `json:"visitIds"`
}

type sitemapRow struct {
	Url         string `json:"url"`
	Hash        string `json:"hash"`
	RawRequest  string `json:"rawRequest"`
	RawResponse string `json:"rawResponse"`
	File        string `json:"file"`
}

type sitemapExport struct {
	Rows []sitemapRow `json:"rows"`
}

func GenerateHTML(result types.Result, rawDir, templatePath, outputPath string) error {
	data := toExportData(result, rawDir)
	jsonBytes, err := json.Marshal(data)
	if err != nil {
		return err
	}

	template, err := os.ReadFile(templatePath)
	if err != nil {
		return fmt.Errorf("read template %s: %w", templatePath, err)
	}

	if !strings.Contains(string(template), dataPlaceholder) {
		return fmt.Errorf("template %s missing placeholder %q", templatePath, dataPlaceholder)
	}

	html := strings.Replace(string(template), dataPlaceholder, string(jsonBytes), 1)
	return os.WriteFile(outputPath, []byte(html), 0644)
}

func GenerateSitemapHTML(result types.Result, templatePath, outputPath string) error {
	data := toSitemapExport(result)
	jsonBytes, err := json.Marshal(data)
	if err != nil {
		return err
	}

	template, err := os.ReadFile(templatePath)
	if err != nil {
		return fmt.Errorf("read template %s: %w", templatePath, err)
	}

	if !strings.Contains(string(template), sitemapDataPlaceholder) {
		return fmt.Errorf("template %s missing placeholder %q", templatePath, sitemapDataPlaceholder)
	}

	html := strings.Replace(string(template), sitemapDataPlaceholder, string(jsonBytes), 1)
	return os.WriteFile(outputPath, []byte(html), 0644)
}

func toExportData(result types.Result, rawDir string) exportData {
	visits := make(map[string]visitExport)
	var allIDs []string

	for i := range result.AllVisits {
		v := result.AllVisits[i]
		id := visitID(&v)
		allIDs = append(allIDs, id)
		reqHeaders, resHeaders, cookies := processor.VisitHTTPMeta(rawDir, &v)
		visits[id] = visitExport{
			ID:              id,
			Url:             v.Url,
			QueryStr:        v.QueryStr,
			QueryMap:        v.QueryMap,
			FormData:        v.FormData,
			FormMap:         v.FormMap,
			Body:            v.Body,
			Method:          v.Method,
			Status:          v.Status,
			ContentType:     v.ContentType,
			Length:          v.Length,
			Hash:            v.Hash,
			Curl:            v.Curl,
			RawRequest:      v.RawRequest,
			RawResponse:     v.RawResponse,
			File:            v.File,
			RequestHeaders:  reqHeaders,
			ResponseHeaders: resHeaders,
			Cookies:         cookies,
		}
	}

	return exportData{
		Visits:      visits,
		Urls:        result.Urls,
		Cookies:     exportFields(result.Cookies),
		Queries:     exportFields(result.Queries),
		FormInputs:  exportFields(result.FormInputs),
		JsonBodies:  exportFields(result.JsonBodies),
		Headers:     exportFields(result.Headers),
		JsUrls:      visitIDs(result.JsUrls),
		HtmlUrls:    visitIDs(result.HtmlUrls),
		JsonUrls:    visitIDs(result.JsonUrls),
		AllVisitIDs: allIDs,
	}
}

func toSitemapExport(result types.Result) sitemapExport {
	rows := make([]sitemapRow, 0, len(result.AllVisits))
	for i := range result.AllVisits {
		v := result.AllVisits[i]
		rows = append(rows, sitemapRow{
			Url:         v.Url,
			Hash:        v.Hash,
			RawRequest:  v.RawRequest,
			RawResponse: v.RawResponse,
			File:        v.File,
		})
	}
	sort.Slice(rows, func(i, j int) bool {
		hi, pi := sitemapURLParts(rows[i].Url)
		hj, pj := sitemapURLParts(rows[j].Url)
		if hi != hj {
			return hi < hj
		}
		if pi != pj {
			return pi < pj
		}
		if rows[i].Url != rows[j].Url {
			return rows[i].Url < rows[j].Url
		}
		if rows[i].Hash != rows[j].Hash {
			return rows[i].Hash < rows[j].Hash
		}
		if rows[i].RawRequest != rows[j].RawRequest {
			return rows[i].RawRequest < rows[j].RawRequest
		}
		return rows[i].RawResponse < rows[j].RawResponse
	})
	return sitemapExport{Rows: rows}
}

func sitemapURLParts(raw string) (host, path string) {
	u, err := url.Parse(raw)
	if err != nil {
		return raw, ""
	}
	host = u.Host
	path = u.EscapedPath()
	if u.RawQuery != "" {
		path += "?" + u.RawQuery
	}
	return host, path
}

func exportFields(fields []types.FieldData) []fieldExport {
	out := make([]fieldExport, 0, len(fields))
	for _, fd := range fields {
		valueVisits := make(map[string][]string)
		for key := range fd.Finding {
			parts := strings.SplitN(key, "\x00", 2)
			if len(parts) != 2 {
				continue
			}
			value, visitID := parts[0], parts[1]
			valueVisits[value] = appendUnique(valueVisits[value], visitID)
		}

		findings := make([]findingExport, 0, len(fd.Findings))
		for _, value := range fd.Findings {
			findings = append(findings, findingExport{
				Value:    value,
				VisitIDs: valueVisits[value],
			})
		}

		out = append(out, fieldExport{
			Name:         fd.Name,
			Findings:     findings,
			FindingCount: fd.FindingCount,
		})
	}
	return out
}

func visitIDs(visits []types.HttpVisit) []string {
	ids := make([]string, 0, len(visits))
	for i := range visits {
		ids = append(ids, visitID(&visits[i]))
	}
	return ids
}

func visitID(v *types.HttpVisit) string {
	if v.RawRequest != "" {
		return strings.TrimSuffix(v.RawRequest, ".req.txt")
	}
	if v.RawResponse != "" {
		return strings.TrimSuffix(v.RawResponse, ".res.txt")
	}
	if v.File != "" {
		parts := strings.SplitN(v.File, ".", 2)
		return parts[0]
	}
	return v.Url
}

func appendUnique(list []string, item string) []string {
	for _, v := range list {
		if v == item {
			return list
		}
	}
	return append(list, item)
}
