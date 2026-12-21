package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"golang.org/x/sys/unix"
)

// Entries are desired state. Retired entries are a durable cleanup journal;
// they survive restarts until their owned kernel objects have been removed.
type policyEntry struct {
	ID int64
	Kind string
	Enabled bool
	Retired bool
	Route policyStaticRoute
	Rule policyRule
	Status string
	Error string
}

func (e policyEntry) spec() any {
	if e.Kind == "route" { return e.Route }
	return e.Rule
}

func policySpecKey(spec any) string {
	b, _ := json.Marshal(spec)
	return string(b)
}

func initPolicyDB(db *sql.DB) error {
	_, err := db.Exec(`CREATE TABLE IF NOT EXISTS policy_entries (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		kind TEXT NOT NULL CHECK(kind IN ('route','rule')),
		spec TEXT NOT NULL,
		enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),
		retired INTEGER NOT NULL DEFAULT 0 CHECK(retired IN (0,1))
	)`)
	return err
}

type policyQueryer interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

func readPolicyEntries(ctx context.Context, db policyQueryer) ([]policyEntry, error) {
	rows, err := db.QueryContext(ctx, `SELECT id,kind,spec,enabled,retired FROM policy_entries ORDER BY id`)
	if err != nil { return nil, err }
	defer rows.Close()
	var out []policyEntry
	for rows.Next() {
		var e policyEntry
		var spec string
		if err := rows.Scan(&e.ID,&e.Kind,&spec,&e.Enabled,&e.Retired); err != nil { return nil, err }
		switch e.Kind {
		case "route": err = json.Unmarshal([]byte(spec), &e.Route)
		case "rule": err = json.Unmarshal([]byte(spec), &e.Rule)
		default: err = fmt.Errorf("unknown policy kind %q",e.Kind)
		}
		if err != nil { return nil, fmt.Errorf("policy row %d: %w",e.ID,err) }
		if err := validatePolicyEntry(e); err != nil { return nil, fmt.Errorf("policy row %d: %w",e.ID,err) }
		out = append(out,e)
	}
	return out, rows.Err()
}

func validatePolicyEntry(e policyEntry) error {
	switch e.Kind {
	case "route": _,err := e.Route.netlinkRoute(); return err
	case "rule": _,err := e.Rule.netlinkRule(); return err
	default: return fmt.Errorf("invalid kind %q",e.Kind)
	}
}

func policyConfigFromEntries(entries []policyEntry) (policyConfig,error) {
	var cfg policyConfig
	for _, e := range entries {
		if !e.Enabled || e.Retired { continue }
		if e.Kind=="route" { cfg.Routes=append(cfg.Routes,e.Route) } else { cfg.Rules=append(cfg.Rules,e.Rule) }
	}
	b,err:=json.Marshal(cfg)
	if err!=nil{return cfg,err}
	return decodePolicyConfig(bytes.NewReader(b))
}

func insertPolicyEntry(ctx context.Context, tx *sql.Tx, e policyEntry) error {
	_,err:=tx.ExecContext(ctx,`INSERT INTO policy_entries(kind,spec,enabled,retired) VALUES(?,?,?,?)`,e.Kind,policySpecKey(e.spec()),e.Enabled,e.Retired)
	return err
}

func policyTransaction(ctx context.Context, db *sql.DB, mutate func(*sql.Tx) error) error {
	tx,err:=db.BeginTx(ctx,nil)
	if err!=nil{return err}
	defer tx.Rollback()
	if err:=mutate(tx);err!=nil{return err}
	entries,err:=readPolicyEntries(ctx,tx)
	if err!=nil{return err}
	if _,err:=policyConfigFromEntries(entries);err!=nil{return err}
	return tx.Commit()
}

func savePolicyEntry(ctx context.Context, db *sql.DB, e policyEntry, remove bool) error {
	if !remove {
		if err:=validatePolicyEntry(e);err!=nil{return err}
	}
	return policyTransaction(ctx,db,func(tx *sql.Tx)error{
		if e.ID==0 && !remove{return insertPolicyEntry(ctx,tx,e)}
		entries,err:=readPolicyEntries(ctx,tx)
		if err!=nil{return err}
		var old *policyEntry
		for i:=range entries{
			if entries[i].ID==e.ID && !entries[i].Retired{old=&entries[i];break}
		}
		if old==nil{return fmt.Errorf("policy entry not found")}
		if !remove && old.Kind!=e.Kind{return fmt.Errorf("cannot change entry kind")}
		if old.Enabled && (remove || !e.Enabled || policySpecKey(old.spec())!=policySpecKey(e.spec())){
			retired:=*old
			retired.Enabled=false
			retired.Retired=true
			if err:=insertPolicyEntry(ctx,tx,retired);err!=nil{return err}
		}
		if remove{
			_,err=tx.ExecContext(ctx,`DELETE FROM policy_entries WHERE id=?`,e.ID)
		}else{
			_,err=tx.ExecContext(ctx,`UPDATE policy_entries SET spec=?,enabled=? WHERE id=?`,policySpecKey(e.spec()),e.Enabled,e.ID)
		}
		return err
	})
}

func importPolicyEntries(ctx context.Context, db *sql.DB, cfg policyConfig) error {
	return policyTransaction(ctx,db,func(tx *sql.Tx)error{
		for _,r:=range cfg.Routes{
			if err:=insertPolicyEntry(ctx,tx,policyEntry{Kind:"route",Route:r,Enabled:true});err!=nil{return err}
		}
		for _,r:=range cfg.Rules{
			if err:=insertPolicyEntry(ctx,tx,policyEntry{Kind:"rule",Rule:r,Enabled:true});err!=nil{return err}
		}
		return nil
	})
}

// Retain a route if another enabled entry still wants the same kernel object
// (e.g. editing only announce_bgp). Never delete a foreign protocol.
func retirePolicyEntry(e policyEntry,cfg policyConfig,ops policyOps) error {
	if e.Kind=="rule"{
		want,err:=e.Rule.netlinkRule()
		if err!=nil{return err}
		for _,s:=range cfg.Rules{
			r,err:=s.netlinkRule()
			if err==nil && policyRuleEqual(*r,*want){return nil}
		}
		rules,err:=ops.rules(want.Family)
		if err!=nil{return err}
		for _,r:=range rules{
			if r.Protocol!=uint8(policyRouteProtocol)||!policyRuleEqual(r,*want){continue}
			if err:=ops.deleteRule(&r);err!=nil&&!errors.Is(err,unix.ENOENT)&&!errors.Is(err,unix.ESRCH){return err}
		}
		return nil
	}
	want,err:=e.Route.netlinkRoute()
	if err!=nil{return err}
	for _,s:=range cfg.Routes{
		r,err:=s.netlinkRoute()
		if err==nil && e.Route.Device==s.Device && policyRouteEqual(r,want){return nil}
	}
	routes,err:=ops.routes(want.Family,want.Table)
	if err!=nil{return err}
	for _,r:=range routes{
		if r.Protocol!=policyRouteProtocol||!policyRouteKeyEqual(r,want){continue}
		index,err:=ops.linkIndex(e.Route.Device)
		if err!=nil{return err}
		want.LinkIndex=index
		if !policyRouteEqual(r,want){continue}
		if err:=ops.deleteRoute(&r);err!=nil&&!errors.Is(err,unix.ENOENT)&&!errors.Is(err,unix.ESRCH){return err}
	}
	return nil
}

func refreshPolicyDB(ctx context.Context,db *sql.DB,ops policyOps)(policyConfig,error,error){
	entries,err:=readPolicyEntries(ctx,db)
	if err!=nil{return policyConfig{},nil,err}
	cfg,err:=policyConfigFromEntries(entries)
	if err!=nil{return cfg,nil,err}
	var cleanup []error
	// Remove selectors before removing their forwarding entries.
	for _,kind:=range []string{"rule","route"}{
		for _,e:=range entries{
			if !e.Retired||e.Kind!=kind{continue}
			if err:=retirePolicyEntry(e,cfg,ops);err!=nil{
				cleanup=append(cleanup,fmt.Errorf("retire policy row %d: %w",e.ID,err))
				continue
			}
			if _,err:=db.ExecContext(ctx,`DELETE FROM policy_entries WHERE id=? AND retired=1`,e.ID);err!=nil{
				cleanup=append(cleanup,err)
			}
		}
	}
	return cfg,errors.Join(cleanup...),nil
}
