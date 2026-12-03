package payments

import "crypto/tls"

// loadMTLSConfig wires up the service-mesh client cert for talking to the
// internal payments backend. The actual cert/key live where ops provisioned
// them -- this just points at the files, it doesn't embed any key material.
func loadMTLSConfig() (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(
		"/opt/app/certs/payments-service-mtls.crt",
		"/opt/app/certs/payments-service-mtls.key",
	)
	if err != nil {
		return nil, err
	}
	return &tls.Config{Certificates: []tls.Certificate{cert}}, nil
}
