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

package dnsdata

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// TestDecodeEmptyLine ensures that decoding an empty record line returns a
// clean error instead of panicking. decodeRtype slices text[:1], which panics
// with "slice bounds out of range" when the input is empty and has zero
// capacity (e.g. a caller-supplied empty/nil slice, or []byte("+")[1:] from a
// bare operator line in the diff-apply path).
func TestDecodeEmptyLine(t *testing.T) {
	codec := &Codec{Serial: 1}

	require.NotPanics(t, func() {
		_, err := codec.DecodeLn([]byte{})
		require.ErrorIs(t, err, ErrBadRType)
	})

	require.NotPanics(t, func() {
		_, err := codec.DecodeLn(nil)
		require.ErrorIs(t, err, ErrBadRType)
	})

	require.NotPanics(t, func() {
		_, err := codec.ConvertLn([]byte{})
		require.ErrorIs(t, err, ErrBadRType)
	})
}
