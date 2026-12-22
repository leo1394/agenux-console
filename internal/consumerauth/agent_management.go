package consumerauth

import (
    "log"
    "maps"
    "slices"
    "strings"
)

// A non-nil policy, including an empty list, supersedes the file defaults.
// Keep the version of each uninterrupted assignment through registry edits.
type tagPolicy struct{
    Binding string `json:"binding"`
    Revision string `json:"revision"`
    Names []string `json:"names"`
    Versions map[string]string `json:"versions"`
}

func(p *tagPolicy)valid()bool{
    if !validClient(p.Binding,"binding")||!validClient(p.Revision,"revision")||p.Names==nil||len(p.Names)!=len(p.Versions){return false}
    tags,err:=parseAgentTags(strings.Join(p.Names,","))
    if err!=nil||!slices.Equal(tags,p.Names){return false}
    for _,name:=range tags{
        if !validClient(p.Versions["tag:"+name],"version"){return false}
    }
    return true
}

// Operator-only metadata is deliberately separate from ApplicationProfile.
type ServicePolicy struct{
    Tags string `json:"agent_tags"`
    Revision string `json:"tag_revision,omitempty"`
}

func(c Client)servicePolicy(id string)ServicePolicy{
    return ServicePolicy{strings.Join(c.tags,","),digest(c.staticBinding(id),c.flowRevision())}
}

func(s *Server)ServicePolicy(id string)ServicePolicy{
    s.apps.RLock()
    defer s.apps.RUnlock()
    c,ok:=s.application(id)
    if !ok{return ServicePolicy{}}
    return c.servicePolicy(id)
}

func(s *Server)SetApplicationTags(id,revision,raw string)error{
    names,err:=parseAgentTags(raw)
    if err!=nil{return err}
    s.apps.Lock()
    defer s.apps.Unlock()
    c,ok:=s.application(id)
    if !ok||revision==""||c.servicePolicy(id).Revision!=revision{return ErrApplication}
    if slices.Equal(names,c.tags){return nil}
    versions,err:=serviceVersions(names,c.agentVersions)
    if err!=nil{return err}
    stamp,err:=NewCredential()
    if err!=nil{return err}
    next:=maps.Clone(s.apps.records)
    r:=next[id]
    r.Tags=&tagPolicy{c.staticBinding(id),stamp,names,versions}
    next[id]=r
    if err=s.saveRegistry(next);err!=nil{return err}
    log.Printf("event=application-tags client_id=%s count=%d",id,len(names))
    return nil
}
