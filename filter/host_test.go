package filter

import "testing"

func TestMatchHost(t *testing.T) {
	tests := []struct {
		host    string
		pattern string
		want    bool
	}{
		{"mascotmyanmar.com", "*.mascotmyanmar.com", true},
		{"www.mascotmyanmar.com", "*.mascotmyanmar.com", true},
		{"evil.com", "*.mascotmyanmar.com", false},
		{"mascotmyanmar.com.evil.com", "*.mascotmyanmar.com", false},
		{"mascotmyanmar.com", "mascotmyanmar.com", true},
		{"www.mascotmyanmar.com", "mascotmyanmar.com", false},
	}
	for _, tt := range tests {
		if got := matchHost(tt.host, tt.pattern); got != tt.want {
			t.Errorf("matchHost(%q, %q) = %v, want %v", tt.host, tt.pattern, got, tt.want)
		}
	}
}
