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

package logger

import (
	"crypto/tls"
	"testing"

	"github.com/coredns/coredns/plugin/test"
	"github.com/coredns/coredns/request"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// TestCollectDNSFlags tests CollectDNSFlags sets the right value w.r.t. each flag
func TestCollectDNSFlags(t *testing.T) {
	m := new(dns.Msg)
	require.Equal(t, "", CollectDNSFlags(m))

	m.Response = true
	require.Contains(t, CollectDNSFlags(m), "QR")

	m.Authoritative = true
	require.Contains(t, CollectDNSFlags(m), "AA")

	m.Truncated = true
	require.Contains(t, CollectDNSFlags(m), "TC")

	m.RecursionDesired = true
	require.Contains(t, CollectDNSFlags(m), "RD")

	m.RecursionAvailable = true
	require.Contains(t, CollectDNSFlags(m), "RA")

	m.Zero = true
	require.Contains(t, CollectDNSFlags(m), "Z")

	m.AuthenticatedData = true
	require.Contains(t, CollectDNSFlags(m), "AD")

	m.CheckingDisabled = true
	require.Contains(t, CollectDNSFlags(m), "CD")

	flagsBefore := CollectDNSFlags(m)
	m.Opcode = 5
	m.Rcode = 3
	flagsAfter := CollectDNSFlags(m)
	require.Equal(t, flagsBefore, flagsAfter)
}

type tlsWriter struct {
	*test.ResponseWriter
}

func (tlsWriter) ConnectionState() *tls.ConnectionState {
	return &tls.ConnectionState{Version: tls.VersionTLS13}
}

type wrapper struct {
	dns.ResponseWriter
}

func TestRequestProtocol(t *testing.T) {
	tcp := &test.ResponseWriter{TCP: true}
	tlsConn := tlsWriter{tcp}
	testCases := []struct {
		name     string
		conn     dns.ResponseWriter // passed to WithConnection
		w        dns.ResponseWriter
		expected string
	}{
		{name: "udp", w: &test.ResponseWriter{}, expected: "UDP"},
		{name: "tcp", w: tcp, expected: "TCP"},
		{name: "tcp wrapped", conn: tcp, w: &wrapper{tcp}, expected: "TCP"},
		{name: "tls", conn: tlsConn, w: tlsConn, expected: "TLS1.3"},
		{name: "tls wrapped", conn: tlsConn, w: &wrapper{tlsConn}, expected: "TLS1.3"},
		{name: "tls without context", w: tlsConn, expected: "TCP"},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			if tc.conn != nil {
				ctx = WithConnection(ctx, tc.conn)
			}
			require.Equal(t, tc.expected, RequestProtocol(ctx, request.Request{W: tc.w}))
		})
	}
}
