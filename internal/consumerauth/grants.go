package consumerauth

import (
    "context"
    "encoding/json"
    "errors"
    "strconv"
    "strings"
    "time"

    "github.com/redis/go-redis/v9"
)

type Grant struct {
    tagEdit string
    toolRevision uint64
    Revision string `json:"app_revision,omitempty"`
    Issuer string `json:"iss"`
    Audience string `json:"aud"`
    Subject string `json:"sub"`
    Tenant string `json:"tenant_id"`
    App string `json:"app_id"`
    Client string `json:"client_id"`
    ClientName string `json:"client_name"`
    ID string `json:"grant_id"`
    Scope string `json:"scope"`
    AgentTags []string `json:"agent_tags"`
    Tools []string `json:"mcp_tools"`
    Confirmation map[string]string `json:"cnf"`
    Authorized int64 `json:"auth_time"`
    Anonymous bool `json:"anonymous"`
    Deadline int64 `json:"deadline"`
}

type Tokens struct {
    Access string `json:"access_token"`
    Refresh string `json:"refresh_token"`
    Type string `json:"token_type"`
    MCPAccess *MCPAccess `json:"mcp_access,omitempty"`
    Lifetime int64 `json:"expires_in"`
    Scope string `json:"scope"`
}

func (s *Server) index(kind TokenKind,token string) string {
    key,err:=Index(s.cfg.KeyID,s.key,kind,token)
    if err!=nil{return ""}
    return s.prefix+key
}

// Keep the old refresh references for the entire family lifetime. A request
// authenticated by another device must never reach the replay branch.
var rotate=redis.NewScript(`
local existing=redis.call('HGET',KEYS[1],'current')
local ref=KEYS[1]
local reauthorize=ARGV[6]=='1'
if ARGV[1]~='' then
    if not existing or (reauthorize and existing~=ARGV[1]) then return 0 end
    local prior=redis.call('HGET',KEYS[1],'binding')
    if not prior then return 0 end
    local original=cjson.decode(prior)
    local revision=original.tool_revision or 0
    if revision>0 then ref=ref..'|'..revision end
    if redis.call('GET',KEYS[4])~=ref then return 0 end
    if reauthorize then
        revision=revision+1
        ref=KEYS[1]..'|'..revision
    end
    if tonumber(ARGV[7])~=revision then return 0 end
    if not reauthorize and existing==ARGV[1] and prior~=ARGV[2] then
        local proposed=cjson.decode(ARGV[2])
        local tools={}
        for _,name in ipairs(original.mcp_tools) do tools[name]=true end
        for _,name in ipairs(proposed.mcp_tools) do
            if not tools[name] then return 0 end
        end
        local versions=proposed.agent_versions
        if versions then
            local allowed=original.agent_versions or {}
            for tag,version in pairs(versions) do
                if allowed[tag]~=version then return 0 end
            end
        end
    end
    if reauthorize or existing~=ARGV[1] or prior~=ARGV[2] then
        if redis.call('EXISTS',KEYS[5])==0 then return redis.error_reply('missing authorization cursor') end
        redis.call('INCR',KEYS[5])
    end
    if existing~=ARGV[1] then
        redis.call('DEL',KEYS[1])
        return -1
    end
    redis.call('EXPIREAT',KEYS[4],ARGV[5])
elseif existing or reauthorize or ARGV[7]~='0' then return 0 end
redis.call('HSET',KEYS[1],'current',KEYS[3],'binding',ARGV[2])
redis.call('EXPIRE',KEYS[1],ARGV[3])
redis.call('SET',KEYS[2],ref,'EX',ARGV[4])
redis.call('SET',KEYS[3],ref,'EX',ARGV[3])
return 1
`)

var denied=errors.New("invalid grant")
var superseded=errors.New("authorization changed")
var expiredGrant=errors.New("authorization unavailable")

func (s *Server) issue(ctx context.Context,g Grant,previous string)(Tokens,error){
    return s.issueTokens(ctx,g,previous,false)
}

func (s *Server) issueTokens(ctx context.Context,g Grant,previous string,reauthorize bool)(Tokens,error){
    var pair Tokens
    if reauthorize{g.toolRevision++}
    if g.Tools==nil{g.Tools=[]string{}}
    if !s.permitsGrant(g)||s.blocked(g){return pair,denied}
    ttl:=min(g.Deadline-time.Now().Unix(),7*86400)
    if ttl<1{return pair,denied}
    access,err:=NewCredential()
    if err!=nil{return pair,err}
    refresh,err:=NewCredential()
    if err!=nil{return pair,err}
    keys:=[]string{s.prefix+"grant:"+g.ID,s.index(Access,access),s.index(Refresh,refresh)}
    if previous!=""{keys=append(keys,previous,s.eventKey())}
    client,ok:=s.registered(g.Client,g.ClientName)
    if !ok||client.tagEdit!=g.tagEdit{return pair,denied}
    data,err:=client.storeGrant(g)
    if err!=nil{return pair,err}
    lifetime:=min(ttl,300)
    result,err:=rotate.Run(ctx,s.db,keys,previous,data,ttl,lifetime,g.Deadline,reauthorize,g.toolRevision).Int()
    if err!=nil{return pair,err}
    if reauthorize&&result==0{return pair,superseded}
    if result==-1{
        s.audit("refresh-replay",g)
        if err=Block(s.cfg.StateDir,"grant",g.ID);err!=nil{return pair,err}
    }
    if result!=1||!s.permitsGrant(g)||s.blocked(g){return pair,denied}
    s.audit("issued",g)
    return Tokens{Access:access,Refresh:refresh,Type:"DPoP",Lifetime:lifetime,Scope:g.Scope},nil
}

var lookup=redis.NewScript(`
local ref=redis.call('GET',KEYS[1])
if not ref then return {} end
local key=string.match(ref,'^[^|]+')
local data=redis.call('HGET',key,'binding')
if not data then return {} end
if ARGV[1]=='1' and redis.call('HGET',key,'current')~=KEYS[1] then return {'superseded'} end
return {data,tostring(redis.call('PTTL',KEYS[1])),ref}
`)

func (s *Server) lookup(ctx context.Context,kind TokenKind,token string)(Grant,int64,error){
    return s.readToken(ctx,kind,token,false)
}

func (s *Server) readToken(ctx context.Context,kind TokenKind,token string,reauthorize bool)(Grant,int64,error){
    var g Grant
    k:=s.index(kind,token)
    if k==""{return g,0,denied}
    row,err:=lookup.Run(ctx,s.db,[]string{k},reauthorize).StringSlice()
    if err!=nil{return g,0,err}
    if reauthorize&&len(row)==0{return g,0,expiredGrant}
    if reauthorize&&len(row)==1&&row[0]=="superseded"{return g,0,superseded}
    var stored storedGrant
    if len(row)!=3||!json.Valid([]byte(row[0])){return g,0,denied}
    dec:=json.NewDecoder(strings.NewReader(row[0]))
    dec.DisallowUnknownFields()
    if dec.Decode(&stored)!=nil||stored.Tools==nil{return g,0,denied}
    // Legacy credentials point directly at the grant key. A manual decision
    // advances the revision, invalidating all older access and refresh tokens.
    ref:=s.prefix+"grant:"+stored.ID
    if stored.ToolRevision>0{ref+="|"+strconv.FormatUint(stored.ToolRevision,10)}
    if row[2]!=ref{return g,0,denied}
    client,ok:=s.registered(stored.Client,stored.ClientName)
    if !ok{return g,0,denied}
    g=client.effectiveGrant(stored)
    if reauthorize&&(g.Revision!=client.revision||s.blockReason(g)=="grant"){return g,0,expiredGrant}
    if !s.permitsGrant(g) || s.blocked(g){return g,0,denied}
    expiry,err:=time.ParseDuration(row[1]+"ms")
    if err!=nil || expiry<=0{return g,0,denied}
    return g,min(time.Now().Add(expiry).Unix(),g.Deadline),nil
}
