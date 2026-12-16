//
// Copyright (c) 2026 Markku Rossi
//
// All rights reserved.
//

package longsocks

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math"
	"math/big"
	"net"
	"net/url"
	"os"
	"strconv"
	"time"
)

type Identity struct {
	Priv *ecdsa.PrivateKey
	Cert *x509.Certificate
}

func (id *Identity) PublicKeyAlgorithm() string {
	pubKey, ok := id.Cert.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return id.Cert.PublicKeyAlgorithm.String()
	}

	return pubKey.Curve.Params().Name
}

func (id *Identity) CertPEM() []byte {
	return pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: id.Cert.Raw,
	})
}

func (id *Identity) TLSCertificate() tls.Certificate {
	return tls.Certificate{
		Certificate: [][]byte{id.Cert.Raw},
		PrivateKey:  id.Priv,
		Leaf:        id.Cert,
	}
}

func (id *Identity) HTTPSCertificate(config *Config) (tls.Certificate, error) {
	// Use P-256 for browser TLS compatibility.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}

	serial, err := rand.Int(rand.Reader, big.NewInt(math.MaxInt64))
	if err != nil {
		return tls.Certificate{}, err
	}

	// Include the same SANs as the existing Longsocks CA,
	// plus the hostname configured for the WebAuthn origin.
	dnsNames := append([]string(nil), id.Cert.DNSNames...)
	ipAddresses := append([]net.IP(nil), id.Cert.IPAddresses...)

	origin, err := url.Parse(config.WebAuthnOrigin())
	if err != nil {
		return tls.Certificate{}, err
	}

	host := origin.Hostname()
	if ip := net.ParseIP(host); ip != nil {
		ipAddresses = append(ipAddresses, ip)
	} else if host != "" {
		dnsNames = append(dnsNames, host)
	}

	now := time.Now()

	tmpl := &x509.Certificate{
		SerialNumber:       serial,
		Subject:            id.Cert.Subject,
		NotBefore:          now.Add(-time.Minute),
		NotAfter:           now.AddDate(1, 0, 0),
		SignatureAlgorithm: x509.ECDSAWithSHA512,

		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},

		BasicConstraintsValid: true,
		AuthorityKeyId:        id.Cert.SubjectKeyId,

		DNSNames:    dnsNames,
		IPAddresses: ipAddresses,
	}

	// The P-521 CA signs a certificate containing a P-256 public key.
	der, err := x509.CreateCertificate(
		rand.Reader,
		tmpl,
		id.Cert,
		&key.PublicKey,
		id.Priv,
	)
	if err != nil {
		return tls.Certificate{}, err
	}

	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, err
	}

	return tls.Certificate{
		Certificate: [][]byte{
			der,
			id.Cert.Raw,
		},
		PrivateKey: key,
		Leaf:       leaf,
	}, nil
}

func (id *Identity) CreateHostCertificate(cfg *Config, dnsNames []string,
	csr *x509.CertificateRequest) (*x509.Certificate, error) {

	serial, err := rand.Int(rand.Reader, big.NewInt(math.MaxInt64))
	if err != nil {
		return nil, err
	}
	subject := pkix.Name{
		Country:      cfg.Longsocksd.Certificate.Country,
		Organization: cfg.Longsocksd.Certificate.Organization,
		CommonName:   cfg.Longsocksd.Certificate.HostCommonName,
	}
	now := time.Now()

	tmpl := &x509.Certificate{
		SignatureAlgorithm: x509.ECDSAWithSHA512,
		SerialNumber:       serial,
		Subject:            subject,
		NotBefore:          now,
		NotAfter:           now.Add(time.Hour * 24 * 365),
		KeyUsage:           x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{
			x509.ExtKeyUsageClientAuth,
		},
		BasicConstraintsValid: true,
		DNSNames:              dnsNames,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, id.Cert,
		csr.PublicKey, id.Priv)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}

	return cert, nil
}

func CreateKeypair() (*ecdsa.PrivateKey, error) {
	return ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
}

func CreateIdentity(cfg *Config) (*Identity, error) {
	priv, err := CreateKeypair()
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(math.MaxInt64))
	if err != nil {
		return nil, err
	}

	subject := pkix.Name{
		Country:      cfg.Longsocksd.Certificate.Country,
		Organization: cfg.Longsocksd.Certificate.Organization,
		CommonName:   cfg.Longsocksd.Certificate.CommonName,
	}
	now := time.Now()

	caTmpl := &x509.Certificate{
		SignatureAlgorithm: x509.ECDSAWithSHA512,
		SerialNumber:       serial,
		Subject:            subject,
		NotBefore:          now,
		NotAfter:           now.Add(time.Hour * 24 * 365 * 20),
		KeyUsage: x509.KeyUsageDigitalSignature |
			x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		ExtKeyUsage: []x509.ExtKeyUsage{
			x509.ExtKeyUsageServerAuth,
			x509.ExtKeyUsageClientAuth,
		},
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,

		DNSNames: []string{
			cfg.Longsocksd.Hostname,
			"localhost",
			"*.localhost",
			"*.local",
		},
		IPAddresses: []net.IP{
			net.ParseIP("192.168.42.254"),
			net.ParseIP("127.0.0.1"),
			net.ParseIP("::1"),
		},
	}
	der, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl,
		&priv.PublicKey, priv)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}

	err = SavePrivateKey(cfg.Longsocksd.PrivateKeyFile, priv)
	if err != nil {
		return nil, err
	}
	err = os.WriteFile(cfg.Longsocksd.CertificateFile, cert.Raw, 0666)
	if err != nil {
		return nil, err
	}

	return &Identity{
		Priv: priv,
		Cert: cert,
	}, nil
}

// SavePrivateKey saves the private key to the specified file.
func SavePrivateKey(name string, privateKey *ecdsa.PrivateKey) error {
	x509Encoded, err := x509.MarshalECPrivateKey(privateKey)
	if err != nil {
		return err
	}
	data := pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: x509Encoded,
	})
	return os.WriteFile(name, data, 0600)
}

func SaveCertificate(name string, der []byte) error {
	return os.WriteFile(name, der, 0666)
}

func LoadIdentity(privFile, certFile string) (*Identity, error) {
	pemEncoded, err := os.ReadFile(privFile)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(pemEncoded)
	if block == nil {
		return nil, fmt.Errorf("invalid PEM data")
	}
	priv, err := x509.ParseECPrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}

	der, err := os.ReadFile(certFile)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}

	return &Identity{
		Priv: priv,
		Cert: cert,
	}, nil
}

func ParseHex(parts []string) ([]byte, error) {
	var result []byte

	for idx, part := range parts {
		for len(part) > 0 {
			if len(part) < 2 {
				return nil, fmt.Errorf("invalid hex string %v", parts[idx])
			}
			u, err := strconv.ParseUint(part[:2], 16, 8)
			if err != nil {
				return nil, err
			}
			result = append(result, byte(u))

			part = part[2:]
		}
	}

	return result, nil
}
