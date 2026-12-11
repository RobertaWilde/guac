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

package server

import (
	"context"
	"sort"
	"sync"
	"testing"
)

type traceTestNode string

func (n traceTestNode) GetId() string { return string(n) }

type traceTestEdges struct {
	direct map[string][]node
	equiva map[string][]node
}

func (e *traceTestEdges) getDirectDependencies(_ context.Context, n node) ([]node, error) {
	return e.direct[n.GetId()], nil
}

func (e *traceTestEdges) getEquivalentNodes(_ context.Context, n node) ([]node, error) {
	return e.equiva[n.GetId()], nil
}

func TestGetTransitiveDependenciesCyclesAndSelfReferences(t *testing.T) {
	edges := &traceTestEdges{
		direct: map[string][]node{
			"a": {traceTestNode("b"), traceTestNode("a")},
			"b": {traceTestNode("c"), traceTestNode("b")},
			"c": {traceTestNode("a"), traceTestNode("d")},
			"d": {traceTestNode("d")},
		},
		equiva: map[string][]node{
			"a": {traceTestNode("x")},
			"x": {traceTestNode("y")},
			"y": {traceTestNode("a"), traceTestNode("z")},
			"z": {traceTestNode("y")},
		},
	}

	got, err := getTransitiveDependencies(context.Background(), traceTestNode("a"), edges)
	if err != nil {
		t.Fatal(err)
	}

	var ids []string
	for _, deps := range got {
		ids = append(ids, deps.GetId())
	}
	sort.Strings(ids)

	want := []string{"b", "c", "d"}
	if len(ids) != len(want) {
		t.Fatalf("got IDs %v, want %v", ids, want)
	}
	for i := range want {
		if ids[i] != want[i] {
			t.Fatalf("got IDs %v, want %v", ids, want)
		}
	}
}

func TestGetTransitiveDependenciesConcurrentIsolation(t *testing.T) {
	edges := &traceTestEdges{
		direct: map[string][]node{
			"a": {traceTestNode("b")},
			"b": {traceTestNode("a"), traceTestNode("c")},
			"c": {traceTestNode("c")},
			"x": {traceTestNode("y")},
			"y": {traceTestNode("x")},
		},
	}

	const requests = 50
	var wg sync.WaitGroup
	errs := make(chan error, requests)
	for i := 0; i < requests; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			start := traceTestNode("a")
			want := []string{"b", "c"}
			if i%2 == 1 {
				start = traceTestNode("x")
				want = []string{"y"}
			}
			got, err := getTransitiveDependencies(context.Background(), start, edges)
			if err != nil {
				errs <- err
				return
			}
			var ids []string
			for _, dep := range got {
				ids = append(ids, dep.GetId())
			}
			sort.Strings(ids)
			if len(ids) != len(want) {
				errs <- &traceMismatchError{got: ids, want: want}
				return
			}
			for j := range want {
				if ids[j] != want[j] {
					errs <- &traceMismatchError{got: ids, want: want}
					return
				}
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

type traceMismatchError struct {
	got  []string
	want []string
}

func (e *traceMismatchError) Error() string {
	return "trace result does not match"
}

func TestPackagePurlRepresentativesDeduplicatesLogicalDependency(t *testing.T) {
	got := packagePurlRepresentatives([]packageIDPurl{
		{id: "3", purl: "pkg:golang/example.com/z@v1"},
		{id: "2", purl: "pkg:golang/example.com/a@v1"},
		{id: "1", purl: "pkg:golang/example.com/a@v1"},
	})

	if len(got) != 2 {
		t.Fatalf("got %d representatives, want 2: %v", len(got), got)
	}
	if got["1"] != "pkg:golang/example.com/a@v1" {
		t.Errorf("got representative %q for package a, want ID 1", got["1"])
	}
	if _, seen := got["2"]; seen {
		t.Errorf("duplicate package a was not collapsed: %v", got)
	}
}
