//
// Copyright 2024 The GUAC Authors.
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
	"fmt"
	"iter"
	"maps"
	"slices"

	gql "github.com/guacsec/guac/pkg/assembler/clients/generated"
	assembler_helpers "github.com/guacsec/guac/pkg/assembler/helpers"
	"github.com/guacsec/guac/pkg/guacrest/helpers"
	"github.com/guacsec/guac/pkg/logging"

	"github.com/Khan/genqlient/graphql"
)

// node is implemented by all GraphQL client types
type node interface {
	GetId() string
}

// edgeGen defines the edges used by the transitive dependencies graph traversal.
type edgeGen interface {
	// getDirectDependencies returns the nodes that are direct dependencies of the input noun.
	getDirectDependencies(ctx context.Context, v node) ([]node, error)

	// getEquivalentNodes returns the nodes that are considered equivalent to the input noun.
	getEquivalentNodes(ctx context.Context, v node) ([]node, error)
}

// byDigest is an edgeGen that observes relationships between nouns when they are
// linked by digest.
//
// The dependency edges are:
// - artifact -> sbom -> package
// - artifact -> sbom -> artifact
// - artifact -> slsa -> artifact
//
// And the equivalence edges are:
// - artifact -> IsOccurrence -> package
// - artifact -> HashEquals -> artifact
//
// byDigest lazily generates edges using calls to the GraphQL server, instead
// of precomputing the graph.
type byDigest struct {
	gqlClient graphql.Client
}

func newByDigest(gqlClient graphql.Client) byDigest {
	return byDigest{gqlClient: gqlClient}
}

// byName is a edgeGen that respects all relationships between nouns, whether they
// are linked by hash or by name. It is useful when SBOMs don't provide the digest
// of the subject.
//
// It implements all edges defined by byDigest, in addition to the following:
// dependency edges:
// - package -> sbom -> package
// - package -> sbom -> artifact
//
// equivalence edges:
// - package -> IsOccurrence -> artifact
//
// byName lazily generates edges using calls to the GraphQL server, instead of
// precomputing the graph.
type byName struct {
	gqlClient graphql.Client
	bd        byDigest
}

func newByName(gqlClient graphql.Client) byName {
	return byName{gqlClient: gqlClient, bd: newByDigest(gqlClient)}
}

//********* The graph traversal *********/

// getReachableNodes walks the graph from start, returning every node reached
// keyed by ID, plus the transitive set of nodes equivalent to start.
func getReachableNodes(
	ctx context.Context,
	start node,
	edges edgeGen) (map[string]node, map[string]struct{}, error) {

	// As the queue in this function is essentially a list of IO actions, this
	// function could be optimized by running through the queue and executing
	// all of them concurrently.

	queue := []node{start}
	visited := map[string]node{}
	enqueued := map[string]struct{}{start.GetId(): {}}
	equivalenceEdges := map[string][]string{}

	for len(queue) > 0 {
		currentNode := queue[0]
		queue = queue[1:]

		currentID := currentNode.GetId()
		if _, ok := visited[currentID]; ok {
			continue
		}
		visited[currentID] = currentNode

		// Get direct dependencies
		direct, err := edges.getDirectDependencies(ctx, currentNode)
		if err != nil {
			return nil, nil, err
		}
		queue = append(queue, enqueueUnseen(direct, enqueued)...)

		equivalent, err := edges.getEquivalentNodes(ctx, currentNode)
		if err != nil {
			return nil, nil, err
		}
		queue = append(queue, enqueueUnseen(equivalent, enqueued)...)
		for _, equivalentNode := range equivalent {
			equivalenceEdges[currentID] = append(equivalenceEdges[currentID], equivalentNode.GetId())
		}
	}

	// Compute equivalence transitively after the walk. IDs are stable graph
	// identities; the client allocates a new Go value for every response.
	nodesEquivalentToStart := map[string]struct{}{start.GetId(): {}}
	equivalenceQueue := []string{start.GetId()}
	for len(equivalenceQueue) > 0 {
		id := equivalenceQueue[0]
		equivalenceQueue = equivalenceQueue[1:]
		for _, equivalentID := range equivalenceEdges[id] {
			if _, seen := nodesEquivalentToStart[equivalentID]; seen {
				continue
			}
			nodesEquivalentToStart[equivalentID] = struct{}{}
			equivalenceQueue = append(equivalenceQueue, equivalentID)
		}
	}
	return visited, nodesEquivalentToStart, nil
}

// enqueueUnseen appends nodes whose IDs have not been queued yet and records
// them in seen. Checking at enqueue time prevents high-fanout graphs from
// filling the queue with duplicate work.
func enqueueUnseen(nodes []node, seen map[string]struct{}) []node {
	dst := make([]node, 0, len(nodes))
	for _, n := range nodes {
		id := n.GetId()
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		dst = append(dst, n)
	}
	return dst
}

func getTransitiveDependencies(
	ctx context.Context,
	start node,
	edges edgeGen) ([]node, error) {

	visited, nodesEquivalentToStart, err := getReachableNodes(ctx, start, edges)
	if err != nil {
		return nil, err
	}

	// Nodes equivalent to the start node are not dependencies
	for id := range nodesEquivalentToStart {
		delete(visited, id)
	}
	return slices.Collect(maps.Values(visited)), nil
}

/********* Implementations of the interface *********/

func (eg byDigest) getDirectDependencies(ctx context.Context, v node) ([]node, error) {
	edgesToPredicates := []gql.Edge{
		gql.EdgeArtifactHasSbom,
		gql.EdgeArtifactHasSlsa,
	}
	edgesFromPredicates := []gql.Edge{
		gql.EdgeHasSbomIncludedSoftware,
		gql.EdgeHasSlsaMaterials,
	}
	return neighborsTwoHops(ctx, eg.gqlClient, v, edgesToPredicates, edgesFromPredicates)
}

func (eg byDigest) getEquivalentNodes(ctx context.Context, v node) ([]node, error) {
	edgesToPredicates := []gql.Edge{
		gql.EdgeArtifactIsOccurrence,
		gql.EdgeArtifactHashEqual,
	}
	edgesFromPredicates := []gql.Edge{
		gql.EdgeIsOccurrenceArtifact,
		gql.EdgeIsOccurrencePackage,
		gql.EdgeHashEqualArtifact,
	}
	return neighborsTwoHops(ctx, eg.gqlClient, v, edgesToPredicates, edgesFromPredicates)
}

func (eg byName) getDirectDependencies(ctx context.Context, v node) ([]node, error) {
	edgesToPredicates := []gql.Edge{
		gql.EdgePackageHasSbom,
		gql.EdgeArtifactHasSbom,
		gql.EdgeArtifactHasSlsa,
	}
	edgesFromPredicates := []gql.Edge{
		gql.EdgeHasSbomIncludedSoftware,
		gql.EdgeHasSlsaMaterials,
	}
	return neighborsTwoHops(ctx, eg.gqlClient, v, edgesToPredicates, edgesFromPredicates)
}

func (eg byName) getEquivalentNodes(ctx context.Context, v node) ([]node, error) {
	edgesToPredicates := []gql.Edge{
		gql.EdgePackageIsOccurrence,
		gql.EdgeArtifactIsOccurrence,
		gql.EdgeArtifactHashEqual,
	}
	edgesFromPredicates := []gql.Edge{
		gql.EdgeIsOccurrenceArtifact,
		gql.EdgeIsOccurrencePackage,
		gql.EdgeHashEqualArtifact,
	}
	return neighborsTwoHops(ctx, eg.gqlClient, v, edgesToPredicates, edgesFromPredicates)
}

//********* GraphQL helper functions *********/

// neighborsTwoHops calls the GraphQL Neighbors endpoint once with edgesToPredicates,
// and then again on the result with edgesFromPredicates.
func neighborsTwoHops(ctx context.Context, gqlClient graphql.Client, v node,
	edgesToPredicates []gql.Edge, edgesFromPredicates []gql.Edge) ([]node, error) {
	predicates, err := neighbors(ctx, gqlClient, v, edgesToPredicates)
	if err != nil {
		return nil, err
	}

	res := []node{}
	for _, predicate := range predicates {
		// EdgeArtifactHasSlsa resolves both ways, so only expand an attestation v
		// is the subject of; "" guards a backend breaking the non-null schema.
		if slsa, ok := predicate.(*gql.AllSLSATree); ok &&
			slsa.Subject.Id != "" && slsa.Subject.Id != v.GetId() {
			continue
		}
		nodes, err := neighbors(ctx, gqlClient, predicate, edgesFromPredicates)
		if err != nil {
			return nil, err
		}
		res = append(res, nodes...)
	}
	return res, nil
}

// neighbors calls the GraphQL Neighbors endpoint.
func neighbors(ctx context.Context, gqlClient graphql.Client, v node, edges []gql.Edge) ([]node, error) {
	logger := logging.FromContext(ctx)
	neighborsResponse, err := gql.Neighbors(ctx, gqlClient, v.GetId(), edges)
	if err != nil {
		logger.Errorf("Neighbors query returned err: %v", err)
		return nil, helpers.Err502
	}
	if neighborsResponse == nil {
		logger.Errorf("Neighbors query returned nil")
		return nil, helpers.Err500
	}
	nodes, err := transformWithError(ctx, neighborsResponse.GetNeighbors(), neighborToNode)
	if err != nil {
		return nil, err
	}
	// neighborToNode yields nil for a package name node; drop those so callers
	// never dequeue a nil node and panic on GetId.
	return slices.DeleteFunc(nodes, func(n node) bool { return n == nil }), nil
}

// Maps a list of As to a list of Bs
func transformWithError[A any, B any](ctx context.Context, lst []A, f func(context.Context, A) (B, error)) ([]B, error) {
	res := []B{}
	for _, x := range lst {
		transformed, err := f(ctx, x)
		if err != nil {
			return nil, err
		}
		res = append(res, transformed)
	}
	return res, nil
}

// neighborToNode returns the GraphQL type that is nested in the neighbors response node.
// For package trees, the leaf version node is returned. Only the types relevant
// to the retrieveDependencies graph traversal are implemented.
func neighborToNode(ctx context.Context, neighborsNode gql.NeighborsNeighborsNode) (node, error) {
	logger := logging.FromContext(ctx)
	switch val := neighborsNode.(type) {
	case *gql.NeighborsNeighborsArtifact:
		if val == nil {
			logger.Errorf("neighbors node is nil")
			return nil, helpers.Err500
		}
		return &val.AllArtifactTree, nil
	case *gql.NeighborsNeighborsPackage:
		if val == nil {
			logger.Errorf("neighbors node is nil")
			return nil, helpers.Err500
		}
		packageVersions := helpers.GetVersionsOfAllPackageTree(val.AllPkgTree)
		if len(packageVersions) > 1 {
			logger.Errorf("NeighborsNeighborsPackage value contains more than one package version node")
			return nil, helpers.Err500
		}

		// this will occur if the neighbors response is a package name node
		if len(packageVersions) == 0 {
			return nil, nil
		}

		return &packageVersions[0], nil
	case *gql.NeighborsNeighborsHasSBOM:
		if val == nil {
			logger.Errorf("neighbors node is nil")
			return nil, helpers.Err500
		}
		return &val.AllHasSBOMTree, nil
	case *gql.NeighborsNeighborsIsOccurrence:
		if val == nil {
			logger.Errorf("neighbors node is nil")
			return nil, helpers.Err500
		}
		return &val.AllIsOccurrencesTree, nil
	case *gql.NeighborsNeighborsHashEqual:
		if val == nil {
			logger.Errorf("neighbors node is nil")
			return nil, helpers.Err500
		}
		return &val.AllHashEqualTree, nil
	case *gql.NeighborsNeighborsHasSLSA:
		if val == nil {
			logger.Errorf("neighbors node is nil")
			return nil, helpers.Err500
		}
		return &val.AllSLSATree, nil
	}
	logger.Errorf("neighborsResponseToNode received an unexpected node type: %T", neighborsNode)
	return nil, helpers.Err500
}

// Maps nodes in the input to a map of "pkg id : purl", ignoring nodes that are not package version nodes.
func mapPkgNodesToPurls(ctx context.Context, gqlClient graphql.Client,
	nodes []node) (map[string]string, error) {
	logger := logging.FromContext(ctx)

	// get the IDs of the package nodes
	pkgIds := pkgVersionIDs(ctx, slices.Values(nodes))

	// Call Nodes to get the entire package trie for each node
	gqlNodes, err := gql.Nodes(ctx, gqlClient, pkgIds)
	if err != nil {
		logger.Errorf("Nodes query returned err: ", err)
		return nil, helpers.Err502
	}
	if gqlNodes == nil {
		logger.Errorf("The Nodes query returned a nil result.")
		return nil, helpers.Err500
	}
	if len(gqlNodes.GetNodes()) != len(pkgIds) {
		logger.Warnf("GQL query \"nodes\" did not return the expected number of results")
	}

	entries := make([]packageIDPurl, 0, len(pkgIds))
	for _, gqlNode := range gqlNodes.GetNodes() {
		if v, ok := gqlNode.(*gql.NodesNodesPackage); ok {
			entries = append(entries, packageIDPurl{
				id:   v.AllPkgTree.Namespaces[0].Names[0].Versions[0].Id,
				purl: assembler_helpers.AllPkgTreeToPurl(&v.AllPkgTree),
			})
		} else {
			logger.Warnf("Nodes query returned an unexpected type: %T", *gqlNode.GetTypename())
		}
	}
	return packagePurlRepresentatives(entries), nil
}

type packageIDPurl struct {
	id   string
	purl string
}

// packagePurlRepresentatives keeps one deterministic ID per logical package.
// A dependency can be represented by multiple graph nodes; collapsing by purl
// prevents the same dependency from being counted several times in a blast
// radius.
func packagePurlRepresentatives(entries []packageIDPurl) map[string]string {
	representativeID := make(map[string]string, len(entries))
	for _, entry := range entries {
		if id, seen := representativeID[entry.purl]; !seen || entry.id < id {
			representativeID[entry.purl] = entry.id
		}
	}

	representatives := make(map[string]string, len(representativeID))
	for purl, id := range representativeID {
		representatives[id] = purl
	}
	return representatives
}

// GetDepsForPackage gets all direct and transitive dependencies for a given purl
func GetDepsForPackage(
	ctx context.Context,
	gqlClient graphql.Client,
	purl string,
) (map[string]string, error) {
	deps, err := dependenciesForPackage(ctx, gqlClient, purl)
	if err != nil {
		return nil, err
	}

	// Map nodes to PURLs
	purls, err := mapPkgNodesToPurls(ctx, gqlClient, deps)
	if err != nil {
		return nil, fmt.Errorf("failed to map dependencies: %w", err)
	}

	return purls, nil
}

func dependenciesForPackage(ctx context.Context, gqlClient graphql.Client, purl string) ([]node, error) {
	// Find the start node
	pkg, err := helpers.FindPackageWithPurl(ctx, gqlClient, purl)
	if err != nil {
		return nil, fmt.Errorf("failed to find package with purl: %w", err)
	}

	// Perform traversal
	deps, err := getTransitiveDependencies(ctx, &pkg, newByName(gqlClient))
	if err != nil {
		return nil, fmt.Errorf("failed to get dependencies: %w", err)
	}
	return deps, nil
}

// GetDepsForArtifact gets all direct and transitive dependencies for a digest
func GetDepsForArtifact(
	ctx context.Context,
	gqlClient graphql.Client,
	digest string,
) (map[string]string, error) {
	// Find the start node
	art, err := helpers.FindArtifactWithDigest(ctx, gqlClient, digest)
	if err != nil {
		return nil, fmt.Errorf("failed to find digest: %w", err)
	}

	edgeGenerator := newByDigest(gqlClient)

	// Perform traversal
	deps, err := getTransitiveDependencies(ctx, &art, edgeGenerator)
	if err != nil {
		return nil, fmt.Errorf("failed to get dependencies: %w", err)
	}

	// Map nodes to PURLs
	purls, err := mapPkgNodesToPurls(ctx, gqlClient, deps)
	if err != nil {
		return nil, fmt.Errorf("failed to map dependencies: %w", err)
	}

	return purls, nil
}

// pkgVersionIDs picks the package version nodes out of a traversal result and
// returns their IDs.
func pkgVersionIDs(ctx context.Context, nodes iter.Seq[node]) []string {
	logger := logging.FromContext(ctx)
	ids := []string{}
	for n := range nodes {
		if v, ok := n.(*gql.AllPkgTreeNamespacesPackageNamespaceNamesPackageNameVersionsPackageVersion); ok {
			if v == nil {
				logger.Warnf("An gql version node is unexpectedly nil")
				continue
			}
			ids = append(ids, v.Id)
		}
	}
	return ids
}
