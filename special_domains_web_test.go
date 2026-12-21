package main

import (
	"fmt"
	"strings"
	"testing"
)

func TestLoadSpecialDomainPage(t *testing.T) {
	db := openDNSRecordTestDB(t)
	for i := 0; i < 45; i++ {
		pattern := fmt.Sprintf("domain-%02d.example", i)
		if _, err := db.Exec(`INSERT INTO special_domains(domain, enabled) VALUES(?, 1)`, pattern); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec(`INSERT INTO special_domains(domain, enabled) VALUES('disabled.example', 0)`); err != nil {
		t.Fatal(err)
	}

	page, err := loadSpecialDomainPage(db, "", 2)
	if err != nil {
		t.Fatal(err)
	}
	if page.Page != 2 || page.TotalPages != 3 || page.TotalDomains != 45 {
		t.Fatalf("pagination = page %d/%d, domains=%d", page.Page, page.TotalPages, page.TotalDomains)
	}
	if len(page.Patterns) != specialDomainPageSize {
		t.Fatalf("patterns = %d, want %d", len(page.Patterns), specialDomainPageSize)
	}
	if page.Patterns[0] != "domain-20.example" || page.Patterns[19] != "domain-39.example" {
		t.Fatalf("unexpected page patterns: first=%q last=%q", page.Patterns[0], page.Patterns[19])
	}
	if !page.HasPrev || !page.HasNext || page.PrevURL != "/special-domains" || page.NextURL != "/special-domains?page=3" {
		t.Fatalf("navigation = %#v", page)
	}
	if page.ReturnURL != "/special-domains?page=2" {
		t.Fatalf("return URL = %q", page.ReturnURL)
	}

	last, err := loadSpecialDomainPage(db, "", 99)
	if err != nil {
		t.Fatal(err)
	}
	if last.Page != 3 || len(last.Patterns) != 5 || !last.HasPrev || last.HasNext {
		t.Fatalf("last page = %#v", last)
	}
}

func TestSpecialDomainsTemplatePaginatesPersistentRows(t *testing.T) {
	data := pageData{
		Title:               "Special domains",
		Path:                "/special-domains",
		Config:              &Config{},
		Message:             "127.0.0.1:8080",
		SpecialDomains:      []string{"domain-20.example", "domain-21.example"},
		SpecialPage:         2,
		SpecialTotalPages:   3,
		SpecialTotalDomains: 45,
		SpecialHasPrev:      true,
		SpecialHasNext:      true,
		SpecialPrevURL:      "/special-domains",
		SpecialNextURL:      "/special-domains?page=3",
		SpecialReturnURL:    "/special-domains?page=2",
	}
	var out strings.Builder
	if err := templates.ExecuteTemplate(&out, "special_domains.html.tmpl", data); err != nil {
		t.Fatal(err)
	}
	html := out.String()
	for _, expected := range []string{
		`45 domains · page 2 of 3`,
		`href="/special-domains?page=3"`,
		`domain-20.example`,
		`domain-21.example`,
		`value="/special-domains?page=2"`,
	} {
		if !strings.Contains(html, expected) {
			t.Fatalf("rendered page does not contain %q", expected)
		}
	}
}

func TestSpecialDomainSearchFiltersAndPaginates(t *testing.T) {
	db := openDNSRecordTestDB(t)
	for i := 0; i < 45; i++ {
		pattern := fmt.Sprintf("google-%02d.example", i)
		if _, err := db.Exec(`INSERT INTO special_domains(domain, enabled, routing_type, routing_target) VALUES(?, 1, 'ipset', 'dnsroute_zapret')`, pattern); err != nil {
			t.Fatal(err)
		}
	}
	for _, pattern := range []string{"unrelated.example", "literal%underscore_.example", "*.wildcard.example"} {
		if _, err := db.Exec(`INSERT INTO special_domains(domain, enabled) VALUES(?, 1)`, pattern); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec(`INSERT INTO special_domains(domain, enabled) VALUES('google-disabled.example', 0)`); err != nil {
		t.Fatal(err)
	}
	page, err := loadSpecialDomainPage(db, "GOOGLE", 2)
	if err != nil {
		t.Fatal(err)
	}
	if page.TotalDomains != 45 || page.TotalPages != 3 || page.Page != 2 || len(page.Patterns) != 20 || page.Patterns[0] != "google-20.example" {
		t.Fatalf("filtered pagination = %#v", page)
	}
	if page.Policies[page.Patterns[0]] != (DomainPolicy{Type: "ipset", Target: "dnsroute_zapret"}) {
		t.Fatalf("missing policy: %#v", page.Policies)
	}
	if page.PrevURL != "/special-domains?q=GOOGLE" || page.NextURL != "/special-domains?page=3&q=GOOGLE" || page.ReturnURL != "/special-domains?page=2&q=GOOGLE" {
		t.Fatalf("filtered navigation = %#v", page)
	}
	last, err := loadSpecialDomainPage(db, "google", 999999)
	if err != nil || last.Page != 3 || len(last.Patterns) != 5 || last.Patterns[0] != "google-40.example" {
		t.Fatalf("clamped page = %#v, error %v", last, err)
	}
	for _, tc := range []struct {
		query   string
		want    int
		invalid bool
	}{
		{query: "/^google-0[0-9]\\.example$/", want: 10},
		{query: "%underscore_", want: 1},
		{query: "*.wildcard", want: 1},
		{query: "not-found", want: 0},
		{query: "/[/", invalid: true},
		{query: strings.Repeat("x", 513), invalid: true},
	} {
		got, err := loadSpecialDomainPage(db, tc.query, 1)
		if err != nil || got.TotalDomains != tc.want || (got.SearchError != "") != tc.invalid {
			t.Fatalf("query %q: view=%#v error=%v", tc.query, got, err)
		}
	}
}

func TestSpecialDomainSearchTemplate(t *testing.T) {
	data := pageData{
		Title:             "Special domains",
		Path:              "/special-domains",
		Config:            &Config{},
		SpecialQuery:      "google",
		SpecialPage:       1,
		SpecialTotalPages: 2,
		SpecialHasNext:    true,
		SpecialNextURL:    "/special-domains?page=2&q=google",
		SpecialReturnURL:  "/special-domains?q=google",
		SpecialDomains:    []string{"googlevideo.com"},
		SpecialPolicies:   map[string]DomainPolicy{"googlevideo.com": {Type: "ipset", Target: "dnsroute_zapret"}},
	}
	var out strings.Builder
	if err := templates.ExecuteTemplate(&out, "special_domains.html.tmpl", data); err != nil {
		t.Fatal(err)
	}
	assertEntryToolbar(t, out.String(), "special", "Add special domain")
	if strings.Contains(out.String(), "Each CSV row contains a domain") {
		t.Fatal("standalone CSV helper text should not be rendered")
	}
	for _, want := range []string{
		`aria-controls="special-add-panel" onclick="toggleEntryForm(this)">Add special domain</button>`,
		`id="special-add-panel" hidden`,
		`id="special-domain-search"`,
		`name="q" value="google"`,
		`href="/special-domains?page=2&amp;q=google"`,
		`value="/special-domains?q=google"`,
		`value="dnsroute_zapret"`,
		`value="ipset" selected`,
	} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("missing %q", want)
		}
	}
}
