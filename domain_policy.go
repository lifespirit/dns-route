package main

import (
	"database/sql"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const (
	domainRoute = "route"
	domainIPSet = "ipset"
)

// An empty target inherits the corresponding global default. Route table 0
// is an explicit alias for main, not an empty target.
type DomainPolicy struct {
	Type   string
	Target string
}

var ipsetNamePattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,29}$`)

func validateIPSetName(name string) error {
	if !ipsetNamePattern.MatchString(name) {
		return fmt.Errorf("invalid ipset base name %q (1-30 characters; IPv6 uses suffix 6)", name)
	}
	return nil
}

func parseDomainPolicy(kind, target string) (DomainPolicy, error) {
	p := DomainPolicy{Type: strings.ToLower(strings.TrimSpace(kind)), Target: strings.TrimSpace(target)}
	if p.Type == "" {
		p.Type = domainRoute
	}
	switch p.Type {
	case domainRoute:
		if p.Target != "" {
			n, err := strconv.ParseUint(p.Target, 10, 32)
			if err != nil {
				return p, fmt.Errorf("invalid route table %q", p.Target)
			}
			p.Target = strconv.FormatUint(n, 10)
		}
	case domainIPSet:
		if p.Target != "" {
			return p, validateIPSetName(p.Target)
		}
	default:
		return p, fmt.Errorf("unsupported domain routing type %q", p.Type)
	}
	return p, nil
}

func (p DomainPolicy) table(cfg *Config) int {
	if p.Target == "" {
		return effectiveRouteTable(cfg.RouteTable)
	}
	n, _ := strconv.ParseUint(p.Target, 10, 32)
	return effectiveRouteTable(int(n))
}

func (p DomainPolicy) ipset(cfg *Config) string {
	if p.Target != "" {
		return p.Target
	}
	return cfg.DefaultIPSet
}

// Longest suffix wins. An exact pattern wins over a wildcard at the same
// suffix; persistent entries override identical patterns from CSV sources.
func (cfg *Config) domainPolicy(name string) (DomainPolicy, bool) {
	name = normalizeName(name)
	for suffix := name; suffix != ""; {
		if _, ok := cfg.SpecialDomains[suffix]; ok {
			p, explicit := cfg.DomainPolicies[suffix]
			if !explicit {
				p = DomainPolicy{Type: domainRoute}
			}
			return p, true
		}
		if suffix != name {
			if _, ok := cfg.SpecialDomains["*."+suffix]; ok {
				p, explicit := cfg.DomainPolicies["*."+suffix]
				if !explicit {
					p = DomainPolicy{Type: domainRoute}
				}
				return p, true
			}
		}
		i := strings.IndexByte(suffix, '.')
		if i < 0 {
			break
		}
		suffix = suffix[i+1:]
	}
	if cfg.SpecialDomainMatcher != nil && cfg.SpecialDomainMatcher.Match(name) {
		return DomainPolicy{Type: domainRoute}, true
	}
	return DomainPolicy{}, false
}

func (cfg *Config) routeTables() []int {
	if cfg.compiledRouteTables != nil {
		return cfg.compiledRouteTables
	}
	tables := map[int]bool{effectiveRouteTable(cfg.RouteTable): true}
	for _, p := range cfg.DomainPolicies {
		if p.Type == domainRoute {
			tables[p.table(cfg)] = true
		}
	}
	out := make([]int, 0, len(tables))
	for t := range tables {
		out = append(out, t)
	}
	sort.Ints(out)
	return out
}

func (cfg *Config) ipsetBases() []string {
	if cfg.compiledIPSetBases != nil {
		return cfg.compiledIPSetBases
	}
	names := map[string]bool{}
	if cfg.DefaultIPSet != "" {
		names[cfg.DefaultIPSet] = true
	}
	for _, p := range cfg.DomainPolicies {
		if p.Type == domainIPSet && p.ipset(cfg) != "" {
			names[p.ipset(cfg)] = true
		}
	}
	out := make([]string, 0, len(names))
	for name := range names {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

func (cfg *Config) validateDomainPolicies() error {
	if cfg.DefaultIPSet != "" {
		if err := validateIPSetName(cfg.DefaultIPSet); err != nil {
			return err
		}
	}
	for pattern, p := range cfg.DomainPolicies {
		if p.Type == domainIPSet && p.ipset(cfg) == "" {
			return fmt.Errorf("domain %s: set default_ipset or an explicit ipset", pattern)
		}
	}
	names := map[string]bool{}
	for _, base := range cfg.ipsetBases() {
		names[base] = true
	}
	for base := range names {
		if names[base+"6"] {
			return fmt.Errorf("ipset names %q and %q conflict with IPv6 suffix", base, base+"6")
		}
	}
	return nil
}

func migrateDomainPolicies(db *sql.DB) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	rows, err := tx.Query("PRAGMA table_info(special_domains)")
	if err != nil {
		return err
	}
	columns := map[string]bool{}
	for rows.Next() {
		var cid, notnull, pk int
		var name, typ string
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &typ, &notnull, &dflt, &pk); err != nil {
			rows.Close()
			return err
		}
		columns[name] = true
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	for _, col := range []struct{ name, definition string }{
		{"routing_type", "TEXT NOT NULL DEFAULT 'route'"},
		{"routing_target", "TEXT NOT NULL DEFAULT ''"},
	} {
		if !columns[col.name] {
			if _, err := tx.Exec("ALTER TABLE special_domains ADD COLUMN " + col.name + " " + col.definition); err != nil {
				return err
			}
		}
	}
	if _, err := tx.Exec("INSERT OR IGNORE INTO settings(key,value) SELECT 'default_route_table',value FROM settings WHERE key='route_table'"); err != nil {
		return err
	}
	if _, err := tx.Exec("DELETE FROM settings WHERE key='route_table'"); err != nil {
		return err
	}
	return tx.Commit()
}
