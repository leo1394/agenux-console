//go:build go1.24

package consumersecurity

import "crypto/tls"

func strictTLS(cfg *tls.Config) error {
    cfg.CurvePreferences=[]tls.CurveID{tls.X25519MLKEM768}
    return nil
}
