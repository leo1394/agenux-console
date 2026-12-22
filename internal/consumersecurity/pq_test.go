//go:build go1.24

package consumersecurity

import (
    "crypto/tls"
    "net/http"
    "net/http/httptest"
    "testing"
)

func TestHybridRequired(t *testing.T){
    // Match the go:debug setting of both entry points.
    t.Setenv("GODEBUG","tlsmlkem=1")
    server:=httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){w.WriteHeader(204)}))
    server.TLS=&tls.Config{MinVersion:tls.VersionTLS13}
    if err:=strictTLS(server.TLS);err!=nil{t.Fatal(err)}
    server.StartTLS()
    defer server.Close()
    for _,curve:=range []tls.CurveID{tls.X25519,tls.X25519MLKEM768}{
        transport:=server.Client().Transport.(*http.Transport).Clone()
        transport.TLSClientConfig.CurvePreferences=[]tls.CurveID{curve}
        if curve==tls.X25519MLKEM768{transport.TLSClientConfig.CurvePreferences=append(transport.TLSClientConfig.CurvePreferences,tls.X25519)}
        transport.TLSClientConfig.MinVersion=tls.VersionTLS13
        client:=http.Client{Transport:transport}
        resp,err:=client.Get(server.URL)
        if resp!=nil{resp.Body.Close()}
        transport.CloseIdleConnections()
        if (err==nil)!=(curve==tls.X25519MLKEM768){t.Fatalf("unexpected handshake for %v: %v",curve,err)}
    }
}
