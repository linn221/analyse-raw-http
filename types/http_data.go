package types

type HttpVisit struct {
	Url         string // fully qualified url that could be visited by browser
	QueryStr    string
	QueryMap    map[string]string
	FormData    string
	FormMap     map[string]string
	Body        string
	Method      string
	Status      int
	ContentType string
	Length      string
	Hash        string // hash of response body
	Curl        string // curl command to replay the request
	RawRequest  string // file name of raw request
	RawResponse string // file name of raw response
	File        string // file name with the extension (.html, .css, .js, .json, ...)
}

type Result struct {
	Urls    []string
	Cookies []FieldData

	Queries    []FieldData
	FormInputs []FieldData
	JsonBodies []FieldData
	Headers    []FieldData // could be either request or response headers that are not usual

	JsUrls    []HttpVisit
	HtmlUrls  []HttpVisit
	JsonUrls  []HttpVisit
	AllVisits []HttpVisit
}

// eg, HotelId will be the Name of FieldData whereas []{"1","2"} will be Findings.
type FieldData struct {
	Name         string
	Finding      map[string]HttpVisit // HttpVisit will point to the HttpVisit of the raw request
	Findings     []string
	FindingCount int
}
