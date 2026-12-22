package consumerauth

import (
    "crypto/subtle"
    "errors"
    "log"
    "net/http"
    "slices"
    "time"
)

// A new Router must demonstrate its own readiness. Never let a heartbeat from
// the previous credential satisfy a health check for a prepared replacement.
type NodeKey struct{
    ID string
    generation uint64
}

func(n Node)ReportKey()NodeKey{return n.key}
func(n Node)PendingKey()NodeKey{return n.next}
func(r nodeEntry)reportKey(pending bool)NodeKey{
    if pending{return NodeKey{r.ID,r.NextGeneration}}
    return NodeKey{r.ID,r.Generation}
}

type NodeStatus struct{
    nodeProfile
    Name string `json:"name"`
    Pending bool `json:"pending"`
    key NodeKey
}

func(s NodeStatus)ReportKey()NodeKey{return s.key}

var ErrRotation=errors.New("node credential change conflicts with current binding")
var ErrNodeAuth=errors.New("node authentication failed")
var errUnchanged=errors.New("node already in requested state")

func(n NodeRegistry)authenticate(r *http.Request,rows []nodeEntry)(int,bool){
    audience,secret,ok:=r.BasicAuth()
    if !ok||len(r.Header.Values("Authorization"))!=1||!validClient(secret,"node")||len(n.cfg.ResourceSecrets[audience])<32{return -1,false}
    verifier:=digest("consumer",secret)
    for i,row:=range rows{
        if row.Bound==0||row.Origin!=n.cfg.Origin||row.Audience!=audience{continue}
        if subtle.ConstantTimeCompare([]byte(row.Verifier),[]byte(verifier))==1{return i,false}
        if row.Until>time.Now().Unix()&&subtle.ConstantTimeCompare([]byte(row.Candidate),[]byte(verifier))==1{return i,true}
    }
    return -1,false
}

// Serialize authentication and state transitions with owner and dashboard
// changes. Failed preparation or an expired candidate leaves the original
// verifier usable. The client keeps its own replacement until commit.
func(n NodeRegistry)Control(r *http.Request,action,id,secret string)(NodeStatus,error){
    var status NodeStatus
    if !validClient(id,"node"){return status,ErrNode}
    if action=="refresh"||action=="cancel"{
        if !validClient(secret,"node"){return status,ErrNode}
    }else if secret!=""{return status,ErrNode}
    apply:=func(rows []nodeEntry)([]nodeEntry,error){
        i,pending:=n.authenticate(r,rows)
        if i<0||rows[i].ID!=id{return nil,ErrNodeAuth}
        row:=&rows[i]
        next:=digest("consumer",secret)
        changed:=true
        switch action{
        case "status":
            changed=false
        case "refresh":
            if pending||next==row.Verifier{return nil,ErrRotation}
            if row.Candidate!=""{
                if row.Candidate!=next{return nil,ErrRotation}
                changed=false
            }else{
                for _,other:=range rows{
                    if other.Verifier==next||other.Candidate==next{return nil,ErrRotation}
                }
                row.NextGeneration++
                row.Candidate=next
                row.Until=time.Now().Add(180*time.Second).Unix()
            }
            pending=true
        case "commit":
            if !pending{
                if row.Candidate!=""{return nil,ErrRotation}
                changed=false
            }else{
                row.Generation=row.NextGeneration
                row.Verifier=row.Candidate
                row.Candidate=""
                row.Until=0
                row.Refreshed=time.Now().Unix()
                pending=false
            }
        case "cancel":
            if pending||row.Verifier==next||row.Candidate!=""&&row.Candidate!=next{return nil,ErrRotation}
            changed=row.Candidate!=""
            row.Candidate=""
            row.Until=0
        case "unbind":
            if pending||row.Candidate!=""{return nil,ErrRotation}
            return slices.Delete(rows,i,i+1),nil
        default:return nil,ErrNode
        }
        status=NodeStatus{n.profile(row.Node),row.Name,pending,row.reportKey(pending)}
        if !changed{return nil,errUnchanged}
        return rows,nil
    }
    var err error
    if action=="status"{
        rows,e:=n.read()
        if e!=nil{return status,e}
        _,err=apply(rows)
    }else{
        err=n.change(apply)
    }
    if err==errUnchanged{return status,nil}
    if err==nil{log.Printf("event=node-%s node=%s",action,id)}
    return status,err
}
