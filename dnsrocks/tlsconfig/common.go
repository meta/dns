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
	"crypto/tls"
	"fmt"
	"strings"
)

// SessionTicketKeysConfig contains the config for handling session resumption
type SessionTicketKeysConfig struct {
	SeedFile               string
	SeedFileReloadInterval int // seconds, 0 to disable reload
}

// TLSConfig contains config for a given TLS Listener
type TLSConfig struct {
	Port int
	// CertFile and KeyFile are comma-separated lists of paths, paired by
	// position, in order of preference.  Each client is served the first
	// certificate that it supports.
	CertFile          string
	KeyFile           string
	SessionTicketKeys SessionTicketKeysConfig
	DoTTLSAEnabled    bool
	DoTTLSATtl        uint32 // TTL of the TLSA record. Note that a value of 0 will make the record default to defaultTLSATtl
}

// LoadTLSCertsFromFiles loads the TLS certs from the paths specified in TLSConfig.
func LoadTLSCertsFromFiles(tlsConfig *TLSConfig) ([]tls.Certificate, error) {
	certFiles := strings.Split(tlsConfig.CertFile, ",")
	keyFiles := strings.Split(tlsConfig.KeyFile, ",")
	if len(certFiles) != len(keyFiles) {
		return nil, fmt.Errorf("got %d cert files but %d key files", len(certFiles), len(keyFiles))
	}
	certs := make([]tls.Certificate, len(certFiles))
	for i := range certFiles {
		var err error
		if certs[i], err = tls.LoadX509KeyPair(certFiles[i], keyFiles[i]); err != nil {
			return nil, fmt.Errorf("loading %q and %q: %w", certFiles[i], keyFiles[i], err)
		}
	}
	return certs, nil
}
