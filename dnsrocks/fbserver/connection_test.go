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
	"crypto/tls"
	"io"
	"net"
	"os"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/facebook/dns/dnsrocks/dnsmetrics"
	"github.com/facebook/dns/dnsrocks/testaid"
)

func TestTLSHandshakeStats(t *testing.T) {
	certfile := testaid.MkTestCert(t)
	defer os.Remove(certfile)
	cert, err := tls.LoadX509KeyPair(certfile, certfile)
	require.NoError(t, err)

	stats := dnsmetrics.NewStats()
	l, err := listenTLS("[::1]:0", net.ListenConfig{}, &tls.Config{Certificates: []tls.Certificate{cert}}, stats)
	require.NoError(t, err)
	defer l.Close()

	done := make(chan struct{})
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			_, _ = io.Copy(io.Discard, conn)
			conn.Close()
			done <- struct{}{}
		}
	}()

	addr := l.Addr().String()
	insecure := &tls.Config{InsecureSkipVerify: true} //nolint:gosec // self-signed test cert
	testCases := []struct {
		name     string
		client   func(t *testing.T)
		expected map[string]int64
	}{
		{
			name: "client alert",
			client: func(t *testing.T) {
				_, err := tls.Dial("tcp", addr, &tls.Config{})
				require.Error(t, err)
			},
			expected: map[string]int64{
				"tcp-tls_connection_Handshake_calls":                      0,
				"tcp-tls_connection_HandshakeError_calls":                 1,
				"tcp-tls_connection_HandshakeAlert_calls":                 1,
				"tcp-tls_connection_HandshakeAlert.bad_certificate_calls": 1,
				"tcp-tls_connection_NoQuery_calls":                        0,
			},
		},
		{
			name: "no handshake",
			client: func(t *testing.T) {
				conn, err := net.Dial("tcp", addr)
				require.NoError(t, err)
				conn.Close()
			},
			expected: map[string]int64{
				"tcp-tls_connection_Handshake_calls":      0,
				"tcp-tls_connection_HandshakeError_calls": 1,
				"tcp-tls_connection_HandshakeAlert_calls": 0,
				"tcp-tls_connection_NoQuery_calls":        0,
			},
		},
		{
			name: "no query",
			client: func(t *testing.T) {
				conn, err := tls.Dial("tcp", addr, insecure)
				require.NoError(t, err)
				conn.Close()
			},
			expected: map[string]int64{
				"tcp-tls_connection_Handshake_calls":      1,
				"tcp-tls_connection_HandshakeError_calls": 0,
				"tcp-tls_connection_HandshakeAlert_calls": 0,
				"tcp-tls_connection_NoQuery_calls":        1,
			},
		},
		{
			name: "query",
			client: func(t *testing.T) {
				conn, err := tls.Dial("tcp", addr, insecure)
				require.NoError(t, err)
				_, err = conn.Write([]byte{0, 1, 0})
				require.NoError(t, err)
				conn.Close()
			},
			expected: map[string]int64{
				"tcp-tls_connection_Handshake_calls":      1,
				"tcp-tls_connection_HandshakeError_calls": 0,
				"tcp-tls_connection_HandshakeAlert_calls": 0,
				"tcp-tls_connection_NoQuery_calls":        0,
			},
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			before := stats.Get()
			tc.client(t)
			<-done
			after := stats.Get()
			for k, v := range tc.expected {
				require.Equal(t, v, after[k]-before[k], k)
			}
		})
	}
}
