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
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"io"
	"net"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/facebook/dns/dnsrocks/dnsmetrics"
	"github.com/facebook/dns/dnsrocks/testaid"
)

const (
	helloStat     = "tls.hello_supports."
	signatureStat = "tls.signature."
)

// statsWithPrefix returns the counters whose names start with prefix, with the
// prefix removed.
func statsWithPrefix(stats *dnsmetrics.Stats, prefix string) map[string]int64 {
	out := map[string]int64{}
	for k, v := range stats.Get() {
		if name, ok := strings.CutPrefix(k, prefix); ok {
			out[name] = v
		}
	}
	return out
}

func TestTLSSignatureStats(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	mldsaKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)

	allTypes := "rsa-p256-p384-p521-ed25519-mldsa44-mldsa65-mldsa87"
	// ML-DSA is only defined for TLS 1.3.
	tls12Types := "rsa-p256-p384-p521-ed25519"
	testCases := []struct {
		name          string
		key           crypto.Signer
		maxVersion    uint16
		expectedHello string
		expectedSig   string
	}{
		{"rsa/TLS1.3", rsaKey, tls.VersionTLS13, allTypes, "rsa_pss_rsae_sha256"},
		{"rsa/TLS1.2", rsaKey, tls.VersionTLS12, tls12Types, "rsa_pss_rsae_sha256"},
		{"ecdsa/TLS1.3", ecKey, tls.VersionTLS13, allTypes, "ecdsa_secp256r1_sha256"},
		{"ecdsa/TLS1.2", ecKey, tls.VersionTLS12, tls12Types, "ecdsa_secp256r1_sha256"},
		{"mldsa/TLS1.3", mldsaKey, tls.VersionTLS13, allTypes, "mldsa65"},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			certfile := testaid.MkTestCertWithKey(t, tc.key)
			defer os.Remove(certfile)
			cert, err := tls.LoadX509KeyPair(certfile, certfile)
			require.NoError(t, err)
			conf := &tls.Config{Certificates: []tls.Certificate{cert}}
			stats := dnsmetrics.NewStats()
			require.NoError(t, instrumentTLSConfig(conf, stats))

			l, err := listenTLS("[::1]:0", net.ListenConfig{}, conf, stats)
			require.NoError(t, err)
			defer l.Close()
			done := make(chan struct{})
			go func() {
				defer close(done)
				conn, err := l.Accept()
				if err != nil {
					return
				}
				_, _ = io.Copy(io.Discard, conn)
				conn.Close()
			}()

			conn, err := tls.Dial("tcp", l.Addr().String(), &tls.Config{
				InsecureSkipVerify: true, //nolint:gosec // self-signed test cert
				MaxVersion:         tc.maxVersion,
			})
			require.NoError(t, err)
			conn.Close()
			<-done

			require.Equal(t, map[string]int64{tc.expectedHello: 1}, statsWithPrefix(stats, helloStat))
			require.Equal(t, map[string]int64{tc.expectedSig: 1}, statsWithPrefix(stats, signatureStat))
		})
	}
}

func TestHelloSupportNone(t *testing.T) {
	// A TLS 1.0 ClientHello can't use any certificate, because the server requires TLS 1.2.
	require.Equal(t, "none", helloSupport(&tls.ClientHelloInfo{SupportedVersions: []uint16{tls.VersionTLS10}}))
}
