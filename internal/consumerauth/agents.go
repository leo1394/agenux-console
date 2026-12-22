package consumerauth

import (
    "context"
    "encoding/json"
    "errors"
    "net/url"
    "regexp"
    "slices"
    "strings"

    "github.com/redis/go-redis/v9"
)

var agentTag=regexp.MustCompile(`^[a-z][a-z0-9_-]{0,62}$`)

func parseAgentTags(raw string)([]string,error){
    if raw==""{return []string{},nil}
    tags:=strings.SplitN(raw,",",65)
    if len(tags)>64{return nil,ErrApplication}
    seen:=map[string]bool{}
    for i,v:=range tags{
        v=strings.TrimSpace(v)
        for _,r:=range v{if r>127{return nil,ErrApplication}}
        v=strings.ToLower(v)
        if !agentTag.MatchString(v)||seen[v]{return nil,ErrApplication}
        tags[i]=v
        seen[v]=true
    }
    slices.Sort(tags)
    return tags,nil
}

func hasServiceSelector(f url.Values)bool{
    for k:=range f{
        switch strings.ToLower(strings.ReplaceAll(k,"_","")){
        case "agentid","agentids","agenttag","agenttags","tag","tags":return true
        }
    }
    return false
}

func serviceVersions(tags []string,prior map[string]string)(map[string]string,error){
    next:=map[string]string{}
    for _,tag:=range tags{
        key:="tag:"+tag
        v:=prior[key]
        if v==""{
            var err error
            v,err=NewCredential()
            if err!=nil{return nil,err}
        }
        next[key]=v
    }
    return next,nil
}

// A single issuer owns the policy snapshot for this origin and Redis
// generation. Keep a service's version only while continuously configured.
// Removing and re-adding its name must never revive a previous grant.
func(s *Server)loadAgentPolicy(ctx context.Context)error{
    key:=s.prefix+"agent-policy"
    var prior map[string]map[string]string
    data,err:=s.db.Get(ctx,key).Bytes()
    if err==nil{
        if err=json.Unmarshal(data,&prior);err!=nil{return err}
    }else if !errors.Is(err,redis.Nil){return err}
    next:=map[string]map[string]string{}
    for id,c:=range s.cfg.Clients{
        if len(c.tags)==0{continue}
        binding:=c.staticBinding(id)
        c.agentVersions,err=serviceVersions(c.tags,prior[binding])
        if err!=nil{return err}
        next[binding]=c.agentVersions
        s.cfg.Clients[id]=c
    }
    if len(next)==0&&len(prior)==0{return nil}
    data,err=json.Marshal(next)
    if err!=nil{return err}
    return s.db.Set(ctx,key,data,0).Err()
}

// Bind pending login codes and anonymous challenges to the policy in
// effect at their creation, independently of the administrator's MCP edit.
func(c Client)flowRevision()string{
    if c.tagEdit!=""{return digest(c.revision,c.tagEdit)}
    if len(c.agentVersions)==0{return c.revision}
    data,_:=json.Marshal(c.agentVersions)
    return digest(c.revision,string(data))
}

// Versions belong only to the stored binding. Neither the public OAuth
// response nor the resource server needs an internal service version.
type storedGrant struct{
    Grant
    Versions map[string]string `json:"agent_versions,omitempty"`
    ToolRevision uint64 `json:"tool_revision,omitempty"`
}

func(c Client)storeGrant(g Grant)([]byte,error){
    if g.AgentTags==nil{g.AgentTags=[]string{}}
    stored:=storedGrant{Grant:g,ToolRevision:g.toolRevision}
    if len(g.AgentTags)>0{
        if len(g.AgentTags)>64{return nil,denied}
        for i,tag:=range g.AgentTags{
            if !agentTag.MatchString(tag)||slices.Index(g.AgentTags,tag)!=i{return nil,denied}
        }
        stored.Versions=map[string]string{}
        for _,tag:=range g.AgentTags{
            key:="tag:"+tag
            version:=c.agentVersions[key]
            if version==""{return nil,denied}
            stored.Versions[key]=version
        }
    }
    return json.Marshal(stored)
}

func(c Client)effectiveGrant(b storedGrant)Grant{
    g:=b.Grant
    g.toolRevision=b.ToolRevision
    g.tagEdit=c.tagEdit
    g.AgentTags=[]string{}
    for _,tag:=range b.AgentTags{
        key:="tag:"+tag
        if v:=c.agentVersions[key];v!=""&&v==b.Versions[key]{g.AgentTags=append(g.AgentTags,tag)}
    }
    slices.Sort(g.AgentTags)
    return g
}
