package main

import "github.com/vishvananda/netlink"

type policyTableKey struct{ family, table int }
type policyObjectKey struct {
	priority    int
	destination string
}
type policyTableSnapshot struct {
	routes map[policyObjectKey][]netlink.Route
	err    error
}
type policyRuleSnapshot struct {
	rules map[int][]netlink.Rule
	err   error
}
type policyLinkSnapshot struct {
	index int
	err   error
}
type policyPassSnapshot struct {
	ops          policyOps
	tables       map[policyTableKey]policyTableSnapshot
	ruleFamilies map[int]policyRuleSnapshot
	links        map[string]policyLinkSnapshot
}

func newPolicyPassSnapshot(ops policyOps) *policyPassSnapshot {
	return &policyPassSnapshot{ops: ops, tables: make(map[policyTableKey]policyTableSnapshot), ruleFamilies: make(map[int]policyRuleSnapshot), links: make(map[string]policyLinkSnapshot)}
}
func (p *policyPassSnapshot) link(name string) (int, error) {
	e, exists := p.links[name]
	if !exists {
		e.index, e.err = p.ops.linkIndex(name)
		p.links[name] = e
	}
	return e.index, e.err
}
func (p *policyPassSnapshot) routes(want netlink.Route) ([]netlink.Route, error) {
	k := policyTableKey{want.Family, want.Table}
	e, exists := p.tables[k]
	if !exists {
		list, err := p.ops.routes(k.family, k.table)
		e.err = err
		if err == nil {
			e.routes = make(map[policyObjectKey][]netlink.Route, len(list))
			for _, r := range list {
				key := policyObjectKey{r.Priority, policyPrefixKey(r.Dst)}
				e.routes[key] = append(e.routes[key], r)
			}
		}
		p.tables[k] = e
	}
	return e.routes[policyObjectKey{want.Priority, policyPrefixKey(want.Dst)}], e.err
}
func (p *policyPassSnapshot) rules(want netlink.Rule) ([]netlink.Rule, error) {
	e, exists := p.ruleFamilies[want.Family]
	if !exists {
		list, err := p.ops.rules(want.Family)
		e.err = err
		if err == nil {
			e.rules = make(map[int][]netlink.Rule, len(list))
			for _, r := range list {
				e.rules[r.Priority] = append(e.rules[r.Priority], r)
			}
		}
		p.ruleFamilies[want.Family] = e
	}
	return e.rules[want.Priority], e.err
}
