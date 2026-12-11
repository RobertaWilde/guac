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

package guacanalytics

import (
	"sync"
	"testing"
)

func TestQueueValuesDeduplicatesPendingNodes(t *testing.T) {
	q := queueValues{}
	q.enqueue("a")
	q.enqueue("a")
	q.enqueue("b")

	if len(q.queue) != 2 {
		t.Fatalf("got %d queued nodes, want 2: %v", len(q.queue), q.queue)
	}
	if got := *q.dequeue(); got != "a" {
		t.Fatalf("got first node %q, want a", got)
	}
	q.enqueue("a")
	if len(q.queue) != 2 {
		t.Fatalf("got %d queued nodes after requeue, want 2: %v", len(q.queue), q.queue)
	}
}

func TestQueueValuesPathIsPerRequest(t *testing.T) {
	const requests = 50
	var wg sync.WaitGroup
	for i := 0; i < requests; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			q := queueValues{}
			q.addPath("shared", "request")
			q.addPath("shared")
			if len(q.path) != 2 || q.path[0] != "shared" || q.path[1] != "request" {
				t.Errorf("request %d got path %v", i, q.path)
			}
		}(i)
	}
	wg.Wait()
}
