package main

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

type policyPageData struct {
	Title,Path,Message string
	ReadOnly bool
	Routes,Rules []policyEntry
	Retired int
	NewRoute,NewRule policyEntry
}

func (e policyEntry) MarkText() string {
	if e.Rule.Mark==nil{return ""}
	return fmt.Sprintf("0x%x",*e.Rule.Mark)
}
func (e policyEntry) MaskText() string {
	if e.Rule.Mask==nil{return ""}
	return fmt.Sprintf("0x%x",*e.Rule.Mask)
}

func (a *App) handlePolicyPage(w http.ResponseWriter,r *http.Request){
	if r.URL.Path!="/routing"{http.NotFound(w,r);return}
	if r.Method!=http.MethodGet{renderError(w,http.StatusMethodNotAllowed,fmt.Errorf("method not allowed"));return}
	data:=policyPageData{Title:"Routing",Path:"/routing",Message:a.adminAddr,ReadOnly:a.policyFile!="",
		NewRoute:policyEntry{Kind:"route",Enabled:true,Route:policyStaticRoute{Table:254}},
		NewRule:policyEntry{Kind:"rule",Enabled:true,Rule:policyRule{Family:4,Table:100,Priority:1000}},
	}
	var entries []policyEntry
	var err error
	if data.ReadOnly{
		for _,s:=range a.policyFileConfig.Routes{entries=append(entries,policyEntry{Kind:"route",Enabled:true,Route:s})}
		for _,s:=range a.policyFileConfig.Rules{entries=append(entries,policyEntry{Kind:"rule",Enabled:true,Rule:s})}
	}else{
		entries,err=readPolicyEntries(r.Context(),a.db)
		if err!=nil{renderError(w,http.StatusInternalServerError,err);return}
	}
	var statuses map[string]string
	if a.policyMgr!=nil{statuses=a.policyMgr.statuses()}
	for _,e:=range entries{
		if e.Retired{data.Retired++;continue}
		e.Status="pending"
		if !e.Enabled{e.Status="disabled"}else if message,ok:=statuses[policySpecKey(e.spec())];ok{
			if message==""{e.Status="active"}else{e.Error=message}
		}
		if e.Kind=="route"{data.Routes=append(data.Routes,e)}else{data.Rules=append(data.Rules,e)}
	}
	if err:=renderTemplateResponse(w,http.StatusOK,"routing.html.tmpl",data);err!=nil{renderError(w,http.StatusInternalServerError,err)}
}

// The existing admin listener is trusted; reject cross-origin browser POSTs
// as an extra guard for routing changes. CLI requests without Origin work.
func (a *App) policyPost(w http.ResponseWriter,r *http.Request,path string,readOnlyOK bool)bool{
	if r.URL.Path!=path{http.NotFound(w,r);return false}
	if r.Method!=http.MethodPost{renderError(w,http.StatusMethodNotAllowed,fmt.Errorf("method not allowed"));return false}
	if a.policyFile!=""&&!readOnlyOK{renderError(w,http.StatusConflict,fmt.Errorf("JSON policy configuration is read-only"));return false}
	if r.Header.Get("Sec-Fetch-Site")=="cross-site"{renderError(w,http.StatusForbidden,fmt.Errorf("cross-site request"));return false}
	if raw:=r.Header.Get("Origin");raw!=""{
		origin,err:=url.Parse(raw)
		if err!=nil||!strings.EqualFold(origin.Host,r.Host)||(origin.Scheme!="http"&&origin.Scheme!="https"){
			renderError(w,http.StatusForbidden,fmt.Errorf("cross-origin request"));return false
		}
	}
	r.Body=http.MaxBytesReader(w,r.Body,1<<20)
	if err:=r.ParseForm();err!=nil{renderError(w,http.StatusBadRequest,err);return false}
	return true
}

func policyFormInt(r *http.Request,key string,optional bool)(int,error){
	s:=strings.TrimSpace(r.PostForm.Get(key))
	if s==""&&optional{return 0,nil}
	n,err:=strconv.ParseUint(s,10,32)
	if err!=nil{return 0,fmt.Errorf("invalid %s",key)}
	return int(n),nil
}

func policyFormMark(r *http.Request,key string)(*uint32,error){
	s:=strings.TrimSpace(r.PostForm.Get(key))
	if s==""{return nil,nil}
	base:=10
	if strings.HasPrefix(strings.ToLower(s),"0x"){base=16;s=s[2:]}
	n,err:=strconv.ParseUint(s,base,32)
	if err!=nil{return nil,fmt.Errorf("invalid %s",key)}
	v:=uint32(n)
	return &v,nil
}

func parsePolicyForm(r *http.Request)(policyEntry,error){
	val:=func(k string)string{return strings.TrimSpace(r.PostForm.Get(k))}
	e:=policyEntry{Kind:val("kind"),Enabled:val("enabled")=="1"}
	id,err:=policyFormInt(r,"id",true)
	if err!=nil{return e,err}
	e.ID=int64(id)
	table,err:=policyFormInt(r,"table",false)
	if err!=nil{return e,err}
	switch e.Kind{
	case "route":
		metric,err:=policyFormInt(r,"metric",true)
		if err!=nil{return e,err}
		e.Route=policyStaticRoute{Destination:val("destination"),Table:table,Device:val("device"),Gateway:val("gateway"),Source:val("source"),Scope:val("scope"),Metric:metric,AnnounceBGP:val("announce_bgp")=="1"}
	case "rule":
		family,err:=policyFormInt(r,"family",false)
		if err!=nil{return e,err}
		priority,err:=policyFormInt(r,"priority",false)
		if err!=nil{return e,err}
		mark,err:=policyFormMark(r,"mark")
		if err!=nil{return e,err}
		mask,err:=policyFormMark(r,"mask")
		if err!=nil{return e,err}
		e.Rule=policyRule{Family:family,Priority:priority,Table:table,Source:val("source"),Destination:val("destination"),Mark:mark,Mask:mask,IIF:val("iif"),OIF:val("oif")}
	default:return e,fmt.Errorf("invalid policy kind")
	}
	return e,validatePolicyEntry(e)
}

func (a *App) policyChanged(w http.ResponseWriter,r *http.Request){
	if a.policyMgr!=nil{policyWake(a.policyMgr.wake)}
	http.Redirect(w,r,"/routing",http.StatusSeeOther)
}

func (a *App) handlePolicySave(w http.ResponseWriter,r *http.Request){
	if !a.policyPost(w,r,"/routing/save",false){return}
	e,err:=parsePolicyForm(r)
	if err!=nil{renderError(w,http.StatusBadRequest,err);return}
	a.policyDBMu.Lock()
	err=savePolicyEntry(r.Context(),a.db,e,false)
	a.policyDBMu.Unlock()
	if err!=nil{renderError(w,http.StatusBadRequest,err);return}
	a.policyChanged(w,r)
}
func (a *App) handlePolicyDelete(w http.ResponseWriter,r *http.Request){
	if !a.policyPost(w,r,"/routing/delete",false){return}
	id,err:=policyFormInt(r,"id",false)
	if err!=nil||id==0{renderError(w,http.StatusBadRequest,fmt.Errorf("invalid id"));return}
	a.policyDBMu.Lock()
	err=savePolicyEntry(r.Context(),a.db,policyEntry{ID:int64(id)},true)
	a.policyDBMu.Unlock()
	if err!=nil{renderError(w,http.StatusBadRequest,err);return}
	a.policyChanged(w,r)
}
func (a *App) handlePolicyImport(w http.ResponseWriter,r *http.Request){
	if !a.policyPost(w,r,"/routing/import",false){return}
	cfg,err:=decodePolicyConfig(strings.NewReader(r.PostForm.Get("config")))
	if err!=nil{renderError(w,http.StatusBadRequest,err);return}
	a.policyDBMu.Lock()
	err=importPolicyEntries(r.Context(),a.db,cfg)
	a.policyDBMu.Unlock()
	if err!=nil{renderError(w,http.StatusBadRequest,err);return}
	a.policyChanged(w,r)
}
func (a *App) handlePolicyReconcile(w http.ResponseWriter,r *http.Request){
	if !a.policyPost(w,r,"/routing/reconcile",true){return}
	if a.policyMgr != nil {
		policyWake(a.policyMgr.wake)
	}
	redirectAdmin(w,r,"/routing")
}
