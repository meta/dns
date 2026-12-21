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

package dnsmetrics

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

func TestSlideWindowExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sw, err := newSlidingWindow(3 * time.Second)
		require.NoError(t, err)
		sw.Add(1)
		sw.Add(2)
		time.Sleep(1500 * time.Millisecond)
		sw.Add(3)
		sw.Add(4)
		sw.Add(5)
		all := swindowStats{min: 1, max: 5, avg: 3, count: 5}
		require.Equal(t, all, sw.Stats())
		time.Sleep(time.Second)
		require.Equal(t, all, sw.Stats())

		// The half second left over from the first advance still counts.
		time.Sleep(500 * time.Millisecond)
		require.Equal(t, swindowStats{min: 3, max: 5, avg: 4, count: 3}, sw.Stats())
		time.Sleep(time.Second)
		require.Equal(t, swindowStats{}, sw.Stats())

		sw.Add(6)
		time.Sleep(24 * time.Hour)
		sw.Add(7)
		require.Equal(t, swindowStats{min: 7, max: 7, avg: 7, count: 1}, sw.Stats())
	})
}

func BenchmarkSlidingWindowAdd(b *testing.B) {
	sw, err := newSlidingWindow(time.Second * 2)
	if err != nil {
		b.Fatalf("failed to create window: %v", err)
	}
	for n := 0; n < b.N; n++ {
		sw.Add(int64(n))
	}
}
