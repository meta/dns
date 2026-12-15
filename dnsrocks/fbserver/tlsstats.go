/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package fbserver

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math/big"
	"strings"

	"github.com/facebook/dns/dnsrocks/dnsmetrics"
)

// certProbe is a stand-in certificate with one type of key, used to ask the
// TLS stack whether a client could be served a certificate of that type.
type certProbe struct {
	name string
	cert tls.Certificate
}

// probeKey is a stand-in private key that only provides a public key.
// Deciding whether a client supports a certificate only inspects the public
// key's type and parameters, so the probes need no real keys.
type probeKey struct {
	pub crypto.PublicKey
}

// Public implements crypto.Signer.
func (k probeKey) Public() crypto.PublicKey { return k.pub }

// Sign implements crypto.Signer.
func (probeKey) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("probe keys cannot sign")
}

func newCertProbe(name string, pub crypto.PublicKey) certProbe {
	return certProbe{name: name, cert: tls.Certificate{PrivateKey: probeKey{pub}}}
}

func mldsaProbeKey(params mldsa.Parameters) *mldsa.PublicKey {
	pub, err := mldsa.NewPublicKey(params, make([]byte, params.PublicKeySize()))
	if err != nil {
		panic(fmt.Sprintf("making %s probe key: %v", params, err))
	}
	return pub
}

// certProbes holds one probe per certificate key type, in a fixed order.
var certProbes = []certProbe{
	// A 2048-bit modulus is large enough for every RSA signature scheme.
	newCertProbe("rsa", &rsa.PublicKey{N: new(big.Int).Lsh(big.NewInt(1), 2047), E: 65537}),
	newCertProbe("p256", &ecdsa.PublicKey{Curve: elliptic.P256()}),
	newCertProbe("p384", &ecdsa.PublicKey{Curve: elliptic.P384()}),
	newCertProbe("p521", &ecdsa.PublicKey{Curve: elliptic.P521()}),
	newCertProbe("ed25519", make(ed25519.PublicKey, ed25519.PublicKeySize)),
	newCertProbe("mldsa44", mldsaProbeKey(mldsa.MLDSA44())),
	newCertProbe("mldsa65", mldsaProbeKey(mldsa.MLDSA65())),
	newCertProbe("mldsa87", mldsaProbeKey(mldsa.MLDSA87())),
}

// helloSupport returns the probe key types that could serve this ClientHello,
// joined by "-" in a fixed order, or "none".  Counting each distinct set
// shows which combinations of certificates would cover which clients, with at
// most 2^len(certProbes) counters.
func helloSupport(chi *tls.ClientHelloInfo) string {
	// The probes have no leaf certificate, so skip the SNI check, which does not
	// depend on the key type.
	hello := *chi
	hello.ServerName = ""
	var names []string
	for _, p := range certProbes {
		if hello.SupportsCertificate(&p.cert) == nil {
			names = append(names, p.name)
		}
	}
	if len(names) == 0 {
		return "none"
	}
	return strings.Join(names, "-")
}

// countingSigner reports the signature scheme of each signature it makes.
// The TLS stack signs once per full handshake, with the selected certificate's
// key and signature scheme.
type countingSigner struct {
	crypto.Signer
	count func(scheme string)
}

// Sign implements crypto.Signer.
func (s countingSigner) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	s.count(signatureSchemeName(s.Public(), opts))
	return s.Signer.Sign(rand, digest, opts)
}

// signatureSchemeName returns the IANA name of the TLS signature scheme of a
// signature made with this key and these options.
func signatureSchemeName(pub crypto.PublicKey, opts crypto.SignerOpts) string {
	hash := opts.HashFunc()
	var name string
	switch pub := pub.(type) {
	case *rsa.PublicKey:
		if _, pss := opts.(*rsa.PSSOptions); pss {
			name = map[crypto.Hash]string{
				crypto.SHA256: "rsa_pss_rsae_sha256",
				crypto.SHA384: "rsa_pss_rsae_sha384",
				crypto.SHA512: "rsa_pss_rsae_sha512",
			}[hash]
		} else {
			name = map[crypto.Hash]string{
				crypto.SHA256: "rsa_pkcs1_sha256",
				crypto.SHA384: "rsa_pkcs1_sha384",
				crypto.SHA512: "rsa_pkcs1_sha512",
				crypto.SHA1:   "rsa_pkcs1_sha1",
			}[hash]
		}
	case *ecdsa.PublicKey:
		// In TLS 1.2, the hash need not match the curve, and the scheme is named
		// by its hash.
		name = map[crypto.Hash]string{
			crypto.SHA256: "ecdsa_secp256r1_sha256",
			crypto.SHA384: "ecdsa_secp384r1_sha384",
			crypto.SHA512: "ecdsa_secp521r1_sha512",
			crypto.SHA1:   "ecdsa_sha1",
		}[hash]
	case ed25519.PublicKey:
		name = "ed25519"
	case *mldsa.PublicKey:
		name = map[mldsa.Parameters]string{
			mldsa.MLDSA44(): "mldsa44",
			mldsa.MLDSA65(): "mldsa65",
			mldsa.MLDSA87(): "mldsa87",
		}[pub.Parameters()]
	}
	if name == "" {
		return "unknown"
	}
	return name
}

// instrumentTLSConfig adds counters for the signature algorithms that each
// client supports, and for the signature scheme selected for each handshake.
func instrumentTLSConfig(conf *tls.Config, stats *dnsmetrics.Stats) error {
	for i := range conf.Certificates {
		signer, ok := conf.Certificates[i].PrivateKey.(crypto.Signer)
		if !ok {
			return fmt.Errorf("certificate %d has no signing key", i)
		}
		conf.Certificates[i].PrivateKey = countingSigner{
			Signer: signer,
			count:  func(scheme string) { stats.IncrementCounter("tls.signature." + scheme) },
		}
	}
	conf.GetConfigForClient = func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
		stats.IncrementCounter("tls.hello_supports." + helloSupport(chi))
		return nil, nil //nolint:nilnil // nil keeps the original config
	}
	return nil
}
