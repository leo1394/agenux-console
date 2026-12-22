//go:build !go1.24

package consumersecurity

import (
    "crypto/tls"
    "errors"
)

func strictTLS(*tls.Config) error {return errors.New("strict hybrid TLS requires Go 1.24 or later")}
