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

package tlsconfig

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"os"
	"testing"
	"time"

	"github.com/facebook/dns/dnsrocks/testaid"

	"github.com/stretchr/testify/require"
)

// Create a TLSConfig suitable for dotTLSAHandler
func makeTLSConfig(certfile string, sessionticketcfg SessionTicketKeysConfig) *TLSConfig {
	return &TLSConfig{
		CertFile:          certfile,
		KeyFile:           certfile,
		SessionTicketKeys: sessionticketcfg,
	}
}

// TestInitTLSConfigLoadsCertAndKey tests that tls implementation successfully loads
// and sets Certificates on tls.Config struct based on our TLSConfig struct
func TestInitTLSConfigLoadsCertAndKey(t *testing.T) {
	certfile := testaid.MkTestCert(t)
	defer os.Remove(certfile)
	tlsconfigstruct := makeTLSConfig(certfile, SessionTicketKeysConfig{})

	tlsconfig, err := InitTLSConfig(context.Background(), tlsconfigstruct)
	require.NotNil(t, tlsconfig.Certificates)
	require.Nil(t, err)
}

// TestInitTLSConfigLoadsCertAndKey tests that tls implementation returns err
// in case of invalid tls certificate paths are provided
func TestInitTLSConfigErrorsOnInvalidCertAndKeyPath(t *testing.T) {
	tmpfile, err := os.CreateTemp("", "example")
	require.Nil(t, err)
	os.Remove(tmpfile.Name())
	tlsconfigstruct := makeTLSConfig(tmpfile.Name(), SessionTicketKeysConfig{})

	tlsconfig, err := InitTLSConfig(context.Background(), tlsconfigstruct)
	require.NotNil(t, err)
	require.Nil(t, tlsconfig)
}

// TestInitTLSConfigLoadsCertAndKey tests that tls implementation returns no err
// in case of invalid tls session ticket seed paths are provided
func TestInitTLSConfigNoErrorOnInvalidResumptionTicket(t *testing.T) {
	certfile := testaid.MkTestCert(t)
	defer os.Remove(certfile)
	tmpfile, err := os.CreateTemp("", "example")
	require.Nil(t, err)
	os.Remove(tmpfile.Name())
	tlsconfigstruct := makeTLSConfig(certfile, SessionTicketKeysConfig{SeedFile: tmpfile.Name()})

	tlsconfig, err := InitTLSConfig(context.Background(), tlsconfigstruct)
	require.Nil(t, err)
	require.NotNil(t, tlsconfig)
}

// TestCancellation exercises (but does not validate) the cancellation
// pathway. It can only catch crash bugs.
func TestCancellation(t *testing.T) {
	certfile := testaid.MkTestCert(t)
	defer os.Remove(certfile)
	tmpfile, err := os.CreateTemp("", "example")
	require.Nil(t, err)
	os.Remove(tmpfile.Name())
	tlsconfigstruct := makeTLSConfig(certfile, SessionTicketKeysConfig{
		SeedFile:               tmpfile.Name(),
		SeedFileReloadInterval: 1, // 1 second
	})

	ctx, cancel := context.WithCancel(context.Background())
	tlsconfig, err := InitTLSConfig(ctx, tlsconfigstruct)
	require.Nil(t, err)
	require.NotNil(t, tlsconfig)

	cancel()
	// Give the loop plenty of time to discover the cancellation.
	time.Sleep(5 * time.Second)
}

// TestInitTLSConfigLoadsMultipleCerts tests that comma-separated cert and key
// paths are loaded in order, and that mismatched lists are rejected.
func TestInitTLSConfigLoadsMultipleCerts(t *testing.T) {
	rsaFile := testaid.MkTestCert(t)
	defer os.Remove(rsaFile)
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	ecFile := testaid.MkTestCertWithKey(t, ecKey)
	defer os.Remove(ecFile)

	conf := &TLSConfig{CertFile: ecFile + "," + rsaFile, KeyFile: ecFile + "," + rsaFile}
	tlsconfig, err := InitTLSConfig(t.Context(), conf)
	require.NoError(t, err)
	require.Len(t, tlsconfig.Certificates, 2)
	require.IsType(t, &ecdsa.PrivateKey{}, tlsconfig.Certificates[0].PrivateKey)
	require.IsType(t, &rsa.PrivateKey{}, tlsconfig.Certificates[1].PrivateKey)

	conf.KeyFile = ecFile
	_, err = InitTLSConfig(t.Context(), conf)
	require.Error(t, err)
}
