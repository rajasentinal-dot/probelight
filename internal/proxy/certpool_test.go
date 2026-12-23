package proxy

import "crypto/x509"

type certPool = x509.CertPool

func newCertPool() *x509.CertPool                    { return x509.NewCertPool() }
