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
	"errors"
	"math"
	"sync"
	"time"

	"github.com/eclesh/welford"
)

// slidingWindow defines a sliding window for use to count averages over time.
type slidingWindow struct {
	mutex       sync.RWMutex
	lastRefresh time.Time
	stats       []*welford.Stats
	pointer     int
}

type swindowStats struct {
	min   int64
	max   int64
	avg   int64
	count int64
}

func newSlidingWindow(sampleLifetime time.Duration) (*slidingWindow, error) {
	if sampleLifetime <= 0 {
		return nil, errors.New("sliding window must be positive")
	}
	// how many seconds of data we store
	secs := int(math.Ceil(sampleLifetime.Seconds()))

	sw := &slidingWindow{
		lastRefresh: time.Now(),
		stats:       make([]*welford.Stats, secs),
	}
	for i := range secs {
		sw.stats[i] = welford.New()
	}

	return sw, nil
}

// advance expires whole seconds on demand, without keeping a goroutine alive
// for every window. The caller must hold sw.mutex.
func (sw *slidingWindow) advance() {
	elapsed := time.Since(sw.lastRefresh).Truncate(time.Second)
	if elapsed <= 0 {
		return
	}
	sw.lastRefresh = sw.lastRefresh.Add(elapsed)
	// After a long idle period a single pass clears every cell.
	steps := min(int64(elapsed/time.Second), int64(len(sw.stats)))
	for range steps {
		sw.pointer = (sw.pointer + 1) % len(sw.stats)
		sw.stats[sw.pointer] = welford.New()
	}
}

// Add adds a new sample into the sliding window
func (sw *slidingWindow) Add(v int64) {
	sw.mutex.Lock()
	defer sw.mutex.Unlock()
	sw.advance()
	for i := range len(sw.stats) {
		sw.stats[i].Add(float64(v))
	}
}

// Stats returns current samples from the sliding window
func (sw *slidingWindow) Stats() swindowStats {
	sw.mutex.Lock()
	defer sw.mutex.Unlock()
	sw.advance()
	// report data from last cell (the one that will be overwritten on next refresh)
	// because it contains aggregates through last sampleLifetime seconds
	oldest := sw.pointer + 1
	if oldest >= len(sw.stats) {
		oldest = 0
	}
	return swindowStats{
		min:   int64(sw.stats[oldest].Min()),
		max:   int64(sw.stats[oldest].Max()),
		avg:   int64(sw.stats[oldest].Mean()),
		count: int64(sw.stats[oldest].Count()),
	}
}
