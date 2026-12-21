package main

import (
	"database/sql"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

const specialDomainPageSize = 20

type SpecialDomainPageView struct {
	Patterns     []string
	Policies     map[string]DomainPolicy
	Query        string
	SearchError  string
	Page         int
	TotalPages   int
	TotalDomains int
	HasPrev      bool
	HasNext      bool
	PrevURL      string
	NextURL      string
	ReturnURL    string
}

func specialDomainPageURL(query string, page int) string {
	values := url.Values{}
	if strings.TrimSpace(query) != "" {
		values.Set("q", query)
	}
	if page > 1 {
		values.Set("page", strconv.Itoa(page))
	}
	if encoded := values.Encode(); encoded != "" {
		return "/special-domains?" + encoded
	}
	return "/special-domains"
}

type specialDomainWebRow struct {
	pattern string
	policy  DomainPolicy
}

func (view *SpecialDomainPageView) appendRow(row specialDomainWebRow) {
	view.Patterns = append(view.Patterns, row.pattern)
	view.Policies[row.pattern] = row.policy
}

func scanSpecialDomainRow(rows *sql.Rows) (specialDomainWebRow, error) {
	var row specialDomainWebRow
	err := rows.Scan(&row.pattern, &row.policy.Type, &row.policy.Target)
	return row, err
}

func loadSpecialDomainPage(db *sql.DB, rawQuery string, requestedPage int) (SpecialDomainPageView, error) {
	view := SpecialDomainPageView{
		Query:      rawQuery,
		Page:       requestedPage,
		TotalPages: 1,
		Policies:   make(map[string]DomainPolicy),
	}
	if view.Page < 1 {
		view.Page = 1
	}
	view.ReturnURL = specialDomainPageURL(rawQuery, view.Page)
	match, err := compileDomainSearch(rawQuery)
	if err != nil {
		view.Page = 1
		view.ReturnURL = specialDomainPageURL(rawQuery, view.Page)
		view.SearchError = err.Error()
		return view, nil
	}
	if db == nil {
		view.Page = 1
		view.ReturnURL = specialDomainPageURL(rawQuery, view.Page)
		return view, nil
	}

	if strings.TrimSpace(rawQuery) == "" {
		if err := db.QueryRow(`SELECT COUNT(*) FROM special_domains WHERE enabled = 1`).Scan(&view.TotalDomains); err != nil {
			return SpecialDomainPageView{}, fmt.Errorf("count special domains: %w", err)
		}
		if view.TotalDomains > 0 {
			view.TotalPages = (view.TotalDomains-1)/specialDomainPageSize + 1
		}
		if view.Page > view.TotalPages {
			view.Page = view.TotalPages
		}
		offset := (view.Page - 1) * specialDomainPageSize
		rows, err := db.Query(`SELECT domain, routing_type, routing_target FROM special_domains WHERE enabled = 1 ORDER BY domain LIMIT ? OFFSET ?`, specialDomainPageSize, offset)
		if err != nil {
			return SpecialDomainPageView{}, fmt.Errorf("list special domains: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			row, err := scanSpecialDomainRow(rows)
			if err != nil {
				return SpecialDomainPageView{}, fmt.Errorf("scan special domain: %w", err)
			}
			view.appendRow(row)
		}
		if err := rows.Err(); err != nil {
			return SpecialDomainPageView{}, fmt.Errorf("iterate special domains: %w", err)
		}
	} else {
		// RE2 and literal substring search share DNS-record semantics. Scan the
		// sorted database once, retaining only the requested and last pages,
		// so even a very large result or out-of-range page uses bounded memory.
		rows, err := db.Query(`SELECT domain, routing_type, routing_target FROM special_domains WHERE enabled = 1 ORDER BY domain`)
		if err != nil {
			return SpecialDomainPageView{}, fmt.Errorf("search special domains: %w", err)
		}
		defer rows.Close()
		lastPage := make([]specialDomainWebRow, 0, specialDomainPageSize)
		for rows.Next() {
			row, err := scanSpecialDomainRow(rows)
			if err != nil {
				return SpecialDomainPageView{}, fmt.Errorf("scan special domain: %w", err)
			}
			if !match(row.pattern) {
				continue
			}
			matchPage := view.TotalDomains/specialDomainPageSize + 1
			if view.TotalDomains%specialDomainPageSize == 0 {
				lastPage = lastPage[:0]
			}
			lastPage = append(lastPage, row)
			if matchPage == view.Page {
				view.appendRow(row)
			}
			view.TotalDomains++
		}
		if err := rows.Err(); err != nil {
			return SpecialDomainPageView{}, fmt.Errorf("iterate special domains: %w", err)
		}
		if view.TotalDomains > 0 {
			view.TotalPages = (view.TotalDomains-1)/specialDomainPageSize + 1
		}
		if view.Page > view.TotalPages {
			view.Page = view.TotalPages
			for _, row := range lastPage {
				view.appendRow(row)
			}
		}
	}

	view.HasPrev = view.Page > 1
	view.HasNext = view.Page < view.TotalPages
	if view.HasPrev {
		view.PrevURL = specialDomainPageURL(rawQuery, view.Page-1)
	}
	if view.HasNext {
		view.NextURL = specialDomainPageURL(rawQuery, view.Page+1)
	}
	view.ReturnURL = specialDomainPageURL(rawQuery, view.Page)
	return view, nil
}
