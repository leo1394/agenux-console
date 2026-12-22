package admin

import (
    "bytes"
    "context"
    "encoding/base64"
    "encoding/json"
    "errors"
    "io"
    "net"
    "net/http"
    "os"
    "path/filepath"
    "time"
)

// Explicit projection keeps changes to private Consumer data out of the dashboard.
type agentStatus struct{
    Instance,Mode string
    Slots,Free,Queued,Waiting,Pending int
    Drain bool
    Tasks []struct{
        ID,Device,State string
        Started int64
    }
    Recent []struct{
        Device string
        Seen int64
    }
    Used []string
}

type agentReport struct{
    ID,Name,AgentType,InstanceID string
    NodeID,Node,Audience string
    Tags []string
    Draining bool
    Status *agentStatus
}

type agentPool struct{
    Issuer,Audience string
    NodeID string
    Agents []agentReport
}

var errStatus=errors.New("invalid agent status")

func readAgents(ctx context.Context,path string,refs []string)(agentPool,error){
    var pool agentPool
    dir,err:=os.Lstat(filepath.Dir(path))
    if err!=nil||!dir.IsDir()||dir.Mode().Perm()&0027!=0{return pool,errStatus}
    st,err:=os.Lstat(path)
    if err!=nil||st.Mode()&os.ModeSocket==0||st.Mode().Perm()&0007!=0{return pool,errStatus}
    transport:=&http.Transport{DisableKeepAlives:true,DisableCompression:true,DialContext:func(ctx context.Context,_,_ string)(net.Conn,error){
        return (&net.Dialer{}).DialContext(ctx,"unix",path)
    }}
    ctx,cancel:=context.WithTimeout(ctx,3*time.Second);defer cancel()
    body,_:=json.Marshal(map[string][]string{"Refs":refs})
    req,err:=http.NewRequestWithContext(ctx,"POST","http://localhost/internal/v1/agents",bytes.NewReader(body))
    if err!=nil{return pool,err}
    req.Header.Set("Content-Type","application/json")
    resp,err:=transport.RoundTrip(req)
    if err!=nil{return pool,err}
    defer resp.Body.Close()
    if resp.StatusCode!=200{return pool,errStatus}
    const limit=5<<20
    data,err:=io.ReadAll(io.LimitReader(resp.Body,limit+1))
    if err!=nil||len(data)>limit||json.Unmarshal(data,&pool)!=nil{return pool,errStatus}
    return pool,validatePool(pool)
}

func validatePool(pool agentPool)error{
    if len(pool.Agents)==0||len(pool.Agents)>64{return errStatus}
    seen:=map[string]bool{}
    for _,a:=range pool.Agents{
        if a.ID==""||seen[a.ID]||a.AgentType==""||a.InstanceID==""||len(a.Tags)>64{return errStatus}
        seen[a.ID]=true
        if s:=a.Status;s!=nil{
            if s.Instance==""||s.Mode!="exclusive"&&s.Mode!="multiplexed"||s.Slots<1||s.Slots>256||s.Free<0||s.Free>s.Slots||
                s.Pending<0||s.Queued<0||s.Waiting<0||s.Queued+s.Waiting>s.Pending||len(s.Tasks)>100||len(s.Recent)>20||len(s.Used)>128{return errStatus}
        }
    }
    return nil
}

// Polls are passive. Grant IDs never leave Console. The response maps only
// requested digests back to the operator's already loaded grants.
func(c *console)agents(w http.ResponseWriter,r *http.Request){
    var input struct{Grants []string}
    if !decode(r,&input)||len(input.Grants)>128{w.WriteHeader(400);return}
    ids:=map[string]string{}
    refs:=[]string{}
    for _,id:=range input.Grants{
        raw,err:=base64.RawURLEncoding.Strict().DecodeString(id)
        if err!=nil||len(raw)!=32||len(id)!=43{w.WriteHeader(400);return}
        ref:=KeyHash(id)
        ids[ref]=id
        refs=append(refs,ref)
    }
    socket:=c.source.AgentStatusSocket()
    pool:=agentPool{Agents:[]agentReport{}}
    localError:=false
    if socket!=""{
        local,err:=readAgents(r.Context(),socket,refs)
        if err!=nil||!c.source.AcceptsAgentPool(local.Issuer,local.Audience){
            localError=true
        }else{pool=local}
    }
    for i,a:=range pool.Agents{
        pool.Agents[i].Audience=pool.Audience
        pool.Agents[i].NodeID,pool.Agents[i].Node="",""
        if a.Status==nil{continue}
        for i,ref:=range a.Status.Used{
            id,ok:=ids[ref];if !ok{w.WriteHeader(503);return}
            a.Status.Used[i]=id
        }
    }
    registry:=c.source.Nodes()
    var nodes []nodeView
    if registry.URL()!=""{
        var err error
        nodes,err=c.mergeNodes(r.Context(),&pool,ids)
        if err!=nil{w.WriteHeader(503);return}
    }else if localError{w.WriteHeader(503);return}
    reply(w,200,map[string]any{"Configured":socket!=""||registry.URL()!="","Audience":pool.Audience,"Agents":pool.Agents,
        "ConsumerURL":registry.URL(),"Audiences":registry.Audiences(),"Nodes":nodes,"LocalError":localError})
}
