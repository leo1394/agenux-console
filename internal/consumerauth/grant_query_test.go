package consumerauth

import (
    "context"
    "errors"
    "strconv"
    "testing"
)

func TestQueryGrantsAcrossBatches(t *testing.T){
    var first,last []GrantSummary
    for i:=0;i<32;i++{
        id:=strconv.Itoa(100+i)
        first=append(first,GrantSummary{ID:"g"+id,Device:"d"+id,Authorized:50,Status:"grant"})
        last=append(last,GrantSummary{ID:"s"+id,Device:"shared",Client:"alpha",Tenant:"one",Authorized:10,Status:"active"})
    }
    first=append(first,GrantSummary{ID:"newest",Device:"shared",Client:"beta",Tenant:"two",Authorized:99,Status:"active"})
    last=append(last,first[0],GrantSummary{ID:"buried",Device:"shared",Client:"alpha",ClientName:"Guard-Test",Tenant:"one",App:"demo",Subject:"Alice",Authorized:1,Status:"grant"},
        GrantSummary{ID:"other",Device:"separate",Subject:"Alice",Authorized:2,Status:"active"})
    scan:=func(ctx context.Context,cursor uint64)([]GrantSummary,uint64,error){
        switch cursor{
        case 0:return first,8,nil
        case 8:return nil,9,nil
        default:return last,0,nil
        }
    }
    query:=func(device,filter,search,cursor string)GrantResults{
        t.Helper()
        res,err:=queryGrants(context.Background(),GrantQuery{Device:device,Search:search,Filter:filter},cursor,scan)
        if err!=nil{t.Fatal(err)}
        if cursor=="0"{
            s:=res.Stats
            if s==nil||s.ActiveDevices!=2||s.HistoryDevices!=32||s.Active!=34||s.Total!=67||s.Multiple!=nil{t.Fatal("incorrect global totals")}
        }else if res.Stats!=nil{t.Fatal("unexpected stats on later page")}
        return res
    }
    for _,term:=range []string{" BURied ","GUARD-TEST","alice","demo","one","alpha","shared"}{
        res:=query("","partial",term,"0")
        if res.Matched!=1||len(res.Items)!=1||res.Cursor!="0"{t.Fatal("missing cross-page match",term)}
        g:=res.Items[0]
        if g.ID!="newest"||g.Clients!=2||g.Tenants!=2||g.Counts.Active!=33||g.Counts.Total!=34{t.Fatal("lost group metadata")}
    }
    for filter,want:=range map[string]int{"all":34,"valid":2,"active":1,"restricted":32,"partial":1}{
        if query("",filter,"","0").Matched!=want{t.Fatal(filter)}
    }
    if query("","restricted","buried","0").Matched!=0{t.Fatal("wrong device classification")}
    if query("shared","active","alice","0").Matched!=0{t.Fatal("unrelated device leaked")}
    if r:=query("shared","restricted","alice","0");r.Matched!=1||r.Items[0].ID!="buried"{t.Fatal("missed old session")}
    for _,device:=range []string{"","shared"}{
        page:=query(device,"all","","0")
        next:=query(device,"all","",page.Cursor)
        if len(page.Items)!=grantPageSize||len(next.Items)!=34-grantPageSize||next.Cursor!="0"||next.Matched!=34{t.Fatal("paging")}
        seen:=map[string]bool{}
        for _,g:=range append(page.Items,next.Items...){
            if seen[g.ID]{t.Fatal("duplicate tie-breaker")}
            seen[g.ID]=true
        }
        if device==""&&query("","restricted",next.Items[0].Device,"0").Matched!=1{t.Fatal("later device not searchable")}
    }
    failed:=errors.New("scan failed")
    _,err:=queryGrants(context.Background(),GrantQuery{Filter:"all"},"0",func(ctx context.Context,c uint64)([]GrantSummary,uint64,error){
        if c==0{return first,42,nil}
        return nil,0,failed
    })
    if !errors.Is(err,failed){t.Fatal("reported partial results")}
}
