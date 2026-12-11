//
// Copyright 2026 The GUAC Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package dependencies

import "testing"

func TestTraverseGraphHandlesCyclesAndSelfReferences(t *testing.T) {
	edges := map[string][]string{
		"a": {"b", "a"},
		"b": {"c", "b"},
		"c": {"a"},
	}

	got := traverseGraph("a", edges)
	if len(got) != 3 {
		t.Fatalf("got %d visited nodes, want 3: %v", len(got), got)
	}
	for _, want := range []string{"a", "b", "c"} {
		if !got[want] {
			t.Errorf("node %q was not visited", want)
		}
	}
}
