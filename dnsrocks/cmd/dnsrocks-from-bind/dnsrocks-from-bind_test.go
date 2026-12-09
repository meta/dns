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

package main

import (
	"fmt"
	"strings"
	"testing"
)

func TestProcessTextRecords(t *testing.T) {
	keyPrefix := strings.Repeat("A", 200)
	keySuffix := strings.Repeat("B", 160)
	tests := []struct {
		name   string
		rrType string
		data   string
		want   string
	}{
		{
			name:   "dkim",
			rrType: "TXT",
			data:   fmt.Sprintf(`"v=DKIM1; k=rsa; p=%s" "%s"`, keyPrefix, keySuffix),
			want:   "v=DKIM1; k=rsa; p=" + keyPrefix + keySuffix,
		},
		{
			name:   "comma in second fragment",
			rrType: "TXT",
			data:   `"v=DMARC1; p=none; rua=mailto:first@example.com" ",mailto:second@example.com"`,
			want:   `v=DMARC1; p=none; rua=mailto:first@example.com\054mailto:second@example.com`,
		},
		{
			name:   "spf",
			rrType: "SPF",
			data:   `"v=spf1 include:_spf." "google.com -all"`,
			want:   "v=spf1 include:_spf.google.com -all",
		},
		{
			name:   "single fragment",
			rrType: "TXT",
			data:   `"verification=value"`,
			want:   "verification=value",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			zone := fmt.Sprintf("example.com. 300 IN %s %s\n", test.rrType, test.data)
			records, err := getRecs(strings.NewReader(zone), "example.com.")
			if err != nil {
				t.Fatal(err)
			}
			got := processRecs(records)[test.rrType]
			want := "'example.com," + test.want + ",3600"
			if len(got) != 1 || got[0] != want {
				t.Fatalf("got %q, want %q", got, want)
			}
		})
	}
}
