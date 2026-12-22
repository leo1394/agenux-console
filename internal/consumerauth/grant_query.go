package consumerauth

import (
    "context"
    "errors"
    "sort"
    "strconv"
    "strings"
    "time"
)

const grantPageSize=25

var ErrGrantQuery=errors.New("invalid grant query")

type GrantQuery struct{
    Device,Search,Filter string
}

type GrantRow struct{
    GrantSummary
    Counts *DeviceCounts `json:",omitempty"`
    Clients int `json:",omitempty"`
    Tenants int `json:",omitempty"`
    Blocked bool `json:",omitempty"`
}

type GrantResults struct{
    Items []GrantRow `json:"items"`
    Cursor string `json:"cursor"`
    Matched int `json:"matched"`
    Stats *GrantStats `json:"stats,omitempty"`
}

type deviceGroup struct{
    latest GrantSummary
    clients,tenants map[string]bool
    matches,blocked bool
}

func(g GrantSummary)newer(other GrantSummary)bool{
    if g.Authorized!=other.Authorized{return g.Authorized>other.Authorized}
    return g.ID>other.ID
}

func(g GrantSummary)matches(term string)bool{
    if term==""{return true}
    for _,v:=range []string{g.ClientName,g.Client,g.App,g.Tenant,g.Device,g.Subject,g.ID}{
        if strings.Contains(strings.ToLower(v),term){return true}
    }
    return false
}

func(s *Server)QueryGrants(ctx context.Context,q GrantQuery,cursor string)(GrantResults,error){
    ctx,cancel:=context.WithTimeout(ctx,7*time.Second)
    defer cancel()
    return queryGrants(ctx,q,cursor,s.Grants)
}

// Match device searches against any grant, but classify each device using all
// its grants. Session searches are constrained to the selected device.
func queryGrants(ctx context.Context,q GrantQuery,cursor string,scan func(context.Context,uint64)([]GrantSummary,uint64,error))(GrantResults,error){
    var after GrantSummary
    if cursor!="0"{
        raw,id,ok:=strings.Cut(cursor,":")
        t,err:=strconv.ParseInt(raw,10,64)
        if !ok||err!=nil||id==""||len(id)>128{return GrantResults{},ErrGrantQuery}
        after=GrantSummary{Authorized:t,ID:id}
    }
    switch q.Filter{
    case "all","active","restricted":
    case "valid","partial":
        if q.Device!=""{return GrantResults{},ErrGrantQuery}
    default:return GrantResults{},ErrGrantQuery
    }
    term:=strings.ToLower(strings.TrimSpace(q.Search))
    result:=GrantResults{Items:[]GrantRow{},Cursor:"0"}
    add:=func(row GrantRow){
        result.Matched++
        if cursor=="0"||after.newer(row.GrantSummary){result.Items=append(result.Items,row)}
    }
    groups:=map[string]*deviceGroup{}
    _,_,stats,err:=scanGrantSet(ctx,scan,func(key string,g GrantSummary){
        if q.Device!=""{
            if key!=q.Device||q.Filter!="all"&&(q.Filter=="active")!=(g.Status=="active"){return}
            if g.matches(term){add(GrantRow{GrantSummary:g})}
            return
        }
        group:=groups[key]
        if group==nil{
            group=&deviceGroup{latest:g,clients:map[string]bool{},tenants:map[string]bool{},blocked:true}
            groups[key]=group
        }
        if g.newer(group.latest){group.latest=g}
        group.clients[g.Client]=true
        group.tenants[g.Tenant]=true
        group.matches=group.matches||g.matches(term)
        group.blocked=group.blocked&&g.Status=="device"
    })
    if err!=nil{return GrantResults{},err}
    for key,group:=range groups{
        if !group.matches{continue}
        counts,ok:=stats.Multiple[key]
        if !ok{
            counts.Total=1
            if group.latest.Status=="active"{counts.Active=1}
        }
        state:="partial"
        if counts.Active==0{state="restricted"}else if counts.Active==counts.Total{state="active"}
        if q.Filter!="all"&&q.Filter!=state&&!(q.Filter=="valid"&&counts.Active>0){continue}
        add(GrantRow{GrantSummary:group.latest,Counts:&counts,Clients:len(group.clients),Tenants:len(group.tenants),Blocked:group.blocked})
    }
    if err=ctx.Err();err!=nil{return GrantResults{},err}
    // The order is independent of Redis SCAN order, even for same-second grants.
    sort.Slice(result.Items,func(i,j int)bool{return result.Items[i].newer(result.Items[j].GrantSummary)})
    if len(result.Items)>grantPageSize{
        result.Items=result.Items[:grantPageSize]
        last:=result.Items[grantPageSize-1]
        result.Cursor=strconv.FormatInt(last.Authorized,10)+":"+last.ID
    }
    if cursor=="0"{
        stats.Multiple=nil
        result.Stats=stats
    }
    return result,nil
}
