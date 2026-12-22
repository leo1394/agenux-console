// Package consumersecurity contains the common transport and device checks for
// the consumer issuer and resource server. It has no SSH authorization path.
package consumersecurity

import (
    "crypto/tls"
    "encoding/json"
    "errors"
    "net"
    "net/http"
    "net/url"
    "os"
    "strings"
    "time"
)

type Service struct {
    Origin string
    Listen string
    CertFile string
    KeyFile string
    StrictPQ bool
}

func HTTPS(value string) bool {
    u,err:=url.Parse(value)
    return err==nil && u.Scheme=="https" && u.Hostname()!="" && u.User==nil && u.RawQuery=="" && u.Fragment=="" && !u.ForceQuery && !strings.ContainsAny(value,"#\\")
}

func ReadConfig(path string,v any) error {
    st,err:=os.Lstat(path)
    if err!=nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077!=0 || st.Size()>1<<20{return errors.New("expected private config file (0600)")}
    raw,err:=os.ReadFile(path)
    if err!=nil{return err}
    dec:=json.NewDecoder(strings.NewReader(string(raw)))
    dec.DisallowUnknownFields()
    if !json.Valid(raw) || dec.Decode(v)!=nil{return errors.New("invalid configuration")}
    return nil
}

func (s Service) Serve(handler http.Handler) error {
    server:=http.Server{Addr:s.Listen,Handler:handler,ReadHeaderTimeout:5*time.Second,ReadTimeout:15*time.Second,IdleTimeout:30*time.Second,MaxHeaderBytes:16384}
    if observer,ok:=handler.(interface{ConnState(net.Conn,http.ConnState)});ok{server.ConnState=observer.ConnState}
    if s.CertFile!="" && s.KeyFile!="" {
        server.TLSConfig=&tls.Config{MinVersion:tls.VersionTLS13}
        if s.StrictPQ {
            if err:=strictTLS(server.TLSConfig);err!=nil{return err}
        }
        return server.ListenAndServeTLS(s.CertFile,s.KeyFile)
    }
    host,_,err:=net.SplitHostPort(s.Listen)
    if err!=nil || !net.ParseIP(host).IsLoopback() || s.StrictPQ || s.CertFile!="" || s.KeyFile!="" {return errors.New("TLS termination by a local proxy requires loopback and non-strict mode")}
    return server.ListenAndServe()
}
