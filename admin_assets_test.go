package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestEmbeddedAdminAssets(t *testing.T) {
	for _, tc := range []struct {
		path string
		want string
	}{
		{"/assets/bootstrap.min.css", "Bootstrap  v5.3.8"},
		{"/assets/admin.css", ".field-row"},
		{"/assets/bootstrap.LICENSE", "MIT License"},
	} {
		rec := httptest.NewRecorder()
		serveAdminAsset(rec, httptest.NewRequest(http.MethodGet, tc.path, nil))
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), tc.want) {
			t.Fatalf("asset %s: status=%d, missing %q", tc.path, rec.Code, tc.want)
		}
		if strings.HasSuffix(tc.path, ".css") && !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/css") {
			t.Fatalf("asset %s: wrong content type %q", tc.path, rec.Header().Get("Content-Type"))
		}
	}
	for _, path := range []string{"/assets/", "/assets/../templates/settings.html.tmpl", "/assets/missing.css"} {
		rec := httptest.NewRecorder()
		serveAdminAsset(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusNotFound {
			t.Fatalf("asset %s: expected 404, got %d", path, rec.Code)
		}
	}
}

func TestSettingsGroupsAndSingleSettingsForm(t *testing.T) {
	var out strings.Builder
	data := pageData{Title: "Settings", Path: "/settings", Config: &Config{}, Settings: map[string]string{}}
	if err := templates.ExecuteTemplate(&out, "settings.html.tmpl", data); err != nil {
		t.Fatal(err)
	}
	html := out.String()
	for _, want := range []string{
		`href="/assets/bootstrap.min.css"`, `href="/assets/admin.css"`,
		`id="vpn-settings-heading">VPN</h2>`,
		`id="route-settings-heading">Routing &amp; defaults</h2>`,
		`id="bgp-settings-heading">BGP</h2>`,
		`id="dns-settings-heading">DNS</h2>`,
		`name="default_route_table"`, `name="default_ipset"`,
		`name="route_ipv4" value="0"`, `name="listener_freebind" value="0"`,
		`name="bgp_password" value=""`,
	} {
		if !strings.Contains(html, want) {
			t.Fatalf("settings HTML missing %q", want)
		}
	}
	if strings.Count(html, `action="/settings/save"`) != 1 {
		t.Fatal("global settings must remain one atomic form")
	}
}
