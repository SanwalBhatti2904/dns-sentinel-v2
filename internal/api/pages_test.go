package api

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestEveryPageRendersAndAssetsExist(t *testing.T) {
	e := newEnv(t)
	jsRe := regexp.MustCompile(`src="(/static/[^"?]+)`)
	for _, p := range pages {
		resp, err := http.Get(e.http.URL + p.Path)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		html := string(b)
		if resp.StatusCode != 200 {
			t.Fatalf("%s: status %d: %s", p.Path, resp.StatusCode, html)
		}
		for _, want := range []string{"<title>" + p.Label, `data-page="` + p.Key + `"`, `id="theme-toggle"`, `/static/js/theme-init.js`, `id="quick-dialog"`, `aria-current="page"`} {
			if !strings.Contains(html, want) {
				t.Errorf("%s: missing %q", p.Path, want)
			}
		}
		// Strict CSP compatibility: no inline scripts, handlers or style attributes.
		for _, tag := range regexp.MustCompile(`(?i)<script[^>]*>`).FindAllString(html, -1) {
			if !strings.Contains(tag, "src=") {
				t.Errorf("%s: inline <script> found: %s", p.Path, tag)
			}
		}
		if regexp.MustCompile(`(?i)\son[a-z]+="`).MatchString(html) || regexp.MustCompile(`(?i)\sstyle="`).MatchString(html) || strings.Contains(html, "<style") {
			t.Errorf("%s: inline handler/style found", p.Path)
		}
		if (p.Key == "overview") != strings.Contains(html, "chart.umd.js") {
			t.Errorf("%s: chart bundle loaded incorrectly", p.Path)
		}
		if resp.Header.Get("Content-Security-Policy") == "" {
			t.Errorf("%s: no CSP", p.Path)
		}
		for _, m := range jsRe.FindAllStringSubmatch(html, -1) {
			file := filepath.Join("../../web", m[1])
			if _, err := os.Stat(file); err != nil {
				t.Errorf("%s: referenced asset %s missing", p.Path, m[1])
			}
		}
	}
	for _, path := range []string{"/nope", "/static/js/does-not-exist.js"} {
		resp, _ := http.Get(e.http.URL + path)
		if resp.StatusCode != 404 {
			t.Errorf("%s status = %d", path, resp.StatusCode)
		}
	}
	req, _ := http.NewRequest("POST", e.http.URL+"/", nil)
	if resp, _ := http.DefaultClient.Do(req); resp.StatusCode != 405 {
		t.Errorf("POST / status = %d", resp.StatusCode)
	}
}
