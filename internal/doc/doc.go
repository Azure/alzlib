// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

// Package doc provides functions to generate documentation for alzlib libraries in Markdown format.
package doc

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"

	"github.com/Azure/alzlib"
	"github.com/Azure/alzlib/internal/processor"
	mapset "github.com/deckarep/golang-set/v2"
	"github.com/nao1215/markdown"
)

var (
	// ErrReadmeGenerationFailed is returned when the README generation fails.
	ErrReadmeGenerationFailed = fmt.Errorf("failed to generate README")
)

// AlzlibReadmeMd generates a Markdown formatted README for the given alzlib libraries.
func AlzlibReadmeMd(ctx context.Context, w io.Writer, libs ...alzlib.LibraryReference) error {
	return AlzlibReadmeMdWithOptions(ctx, w, nil, libs...)
}

// AlzlibReadmeMdWithOptions is AlzlibReadmeMd with control over the alzlib options, so that
// callers can document a library member that redefines assets provided by its dependencies.
// A nil opts uses the alzlib defaults.
func AlzlibReadmeMdWithOptions(
	ctx context.Context,
	w io.Writer,
	opts *alzlib.Options,
	libs ...alzlib.LibraryReference,
) error {
	az := alzlib.NewAlzLib(opts)
	if err := az.Init(ctx, libs...); err != nil {
		return fmt.Errorf("doc.AlzlibReadmeMdWithOptions: failed to initialize alzlib: %w", err)
	}

	return alzlibReadmeMd(w, az, nil)
}

// AlzlibMemberReadmeMdWithOptions is AlzlibReadmeMdWithOptions for a library member that customizes
// the libraries that it depends on. It documents only the assets that the member declares itself.
// The member is the last library in libs, the one whose metadata is used for the title.
// All the libraries are processed, so references to the assets of the dependencies are resolved
// as usual, but those assets are not listed. Archetype overrides are documented as their base
// archetype and the changes that they make to it.
// A nil opts uses the alzlib defaults.
func AlzlibMemberReadmeMdWithOptions(
	ctx context.Context,
	w io.Writer,
	opts *alzlib.Options,
	libs ...alzlib.LibraryReference,
) error {
	if len(libs) == 0 {
		return errors.New("doc.AlzlibMemberReadmeMdWithOptions: no library member to document")
	}

	az := alzlib.NewAlzLib(opts)
	if err := az.Init(ctx, libs...); err != nil {
		return fmt.Errorf("doc.AlzlibMemberReadmeMdWithOptions: failed to initialize alzlib: %w", err)
	}

	scope, err := newMemberScope(libs[len(libs)-1])
	if err != nil {
		return fmt.Errorf("doc.AlzlibMemberReadmeMdWithOptions: %w", err)
	}

	return alzlibReadmeMd(w, az, scope)
}

// alzlibReadmeMd writes the README. A nil scope documents all the assets in az.
func alzlibReadmeMd(w io.Writer, az *alzlib.AlzLib, scope *memberScope) error {
	metadataS := az.Metadata()
	metad := metadataS[len(metadataS)-1]

	md := markdown.NewMarkdown(w)

	md = alzlibReadmeMdTitle(md, metad)
	md = alzlibReadmeMdScope(md, scope)
	md = alzlibReadmeMdDependencies(md, metad.Dependencies())
	md = alzlibReadmeMdUsage(md, metad.Path())
	md = alzlibReadmeMdArchitectures(md, az, scope)
	md = alzlibReadmeMdArchetypes(md, az, scope)
	md = alzlibReadmeMdPolicyDefaultValues(md, az, scope)
	md = md.HorizontalRule()
	md = alzlibReadmeMdContents(md, az, scope)

	err := md.Build()
	if err != nil {
		return errors.Join(ErrReadmeGenerationFailed, err)
	}

	return nil
}

// assetKind is a kind of asset that a library member can declare.
type assetKind int

const (
	archetypeKind assetKind = iota
	architectureKind
	policyAssignmentKind
	policyDefaultValueKind
	policyDefinitionKind
	policySetDefinitionKind
	roleDefinitionKind
)

// memberScope holds the names of the assets that a library member declares itself.
// A nil *memberScope means that all the assets are documented.
type memberScope struct {
	declared           map[assetKind]mapset.Set[string]
	archetypeOverrides map[string]*processor.LibArchetypeOverride
}

// newMemberScope processes the files of the library member on their own. AlzLib.Init processes
// each library in the same way before it merges the results, and uses the same names, so the
// names can be looked up in the merged AlzLib. The member must have been fetched.
func newMemberScope(member alzlib.LibraryReference) (*memberScope, error) {
	if member == nil || member.FS() == nil {
		return nil, fmt.Errorf("newMemberScope: library member %v has not been fetched", member)
	}

	res := processor.NewResult()
	if err := processor.NewClient(member.FS()).Process(res); err != nil {
		return nil, fmt.Errorf("newMemberScope: error processing library member %s: %w", member, err)
	}

	archetypes := mapset.NewThreadUnsafeSetFromMapKeys(res.LibArchetypes)
	archetypes.Append(slices.Collect(maps.Keys(res.LibArchetypeOverrides))...)

	return &memberScope{
		declared: map[assetKind]mapset.Set[string]{
			archetypeKind:           archetypes,
			architectureKind:        mapset.NewThreadUnsafeSetFromMapKeys(res.LibArchitectures),
			policyAssignmentKind:    mapset.NewThreadUnsafeSetFromMapKeys(res.PolicyAssignments),
			policyDefaultValueKind:  mapset.NewThreadUnsafeSetFromMapKeys(res.LibDefaultPolicyValues),
			policyDefinitionKind:    mapset.NewThreadUnsafeSetFromMapKeys(res.PolicyDefinitions),
			policySetDefinitionKind: mapset.NewThreadUnsafeSetFromMapKeys(res.PolicySetDefinitions),
			roleDefinitionKind:      mapset.NewThreadUnsafeSetFromMapKeys(res.RoleDefinitions),
		},
		archetypeOverrides: res.LibArchetypeOverrides,
	}, nil
}

// keep returns the names that the member declares, in the same order.
// A nil scope keeps all the names.
func (s *memberScope) keep(kind assetKind, names []string) []string {
	if s == nil {
		return names
	}

	return slices.DeleteFunc(names, func(name string) bool {
		return !s.declared[kind].Contains(name)
	})
}

// archetypeOverride returns the archetype override that the member declares with this name.
func (s *memberScope) archetypeOverride(name string) (*processor.LibArchetypeOverride, bool) {
	if s == nil {
		return nil, false
	}

	ovr, ok := s.archetypeOverrides[name]

	return ovr, ok
}

func alzlibReadmeMdScope(md *markdown.Markdown, scope *memberScope) *markdown.Markdown {
	if scope == nil {
		return md
	}

	return md.Note("This document only lists the assets that this library member declares. " +
		"The assets of its dependencies are not listed, see the documentation of each dependency.").
		LF()
}

func alzlibReadmeMdTitle(md *markdown.Markdown, metad *alzlib.Metadata) *markdown.Markdown {
	name := metad.Name()
	if name == "" {
		name = "No name in metadata"
	}

	displayName := metad.DisplayName()
	if displayName == "" {
		displayName = "No display name in metadata"
	}

	description := metad.Description()
	if description == "" {
		description = "No description in metadata"
	}

	return md.H1f("%s (%s)", name, displayName).LF().
		PlainText(description).LF()
}

func alzlibReadmeMdDependencies(
	md *markdown.Markdown,
	deps alzlib.LibraryReferences,
) *markdown.Markdown {
	if len(deps) == 0 {
		return md
	}

	md = md.H2("Dependencies").LF()
	for _, dep := range deps {
		md = md.BulletList(dep.String())
	}

	return md.LF()
}

func alzlibReadmeMdUsage(md *markdown.Markdown, path string) *markdown.Markdown {
	return md.H2("Usage").LF().
		CodeBlocks(markdown.SyntaxHighlight("terraform"), fmt.Sprintf(`provider "alz" {
  library_references = [
    {
      path = "%s"
      ref  = "0000.00.0" # Replace with the desired version
    }
  ]
}`, path)).LF()
}

func alzlibReadmeMdArchitectures(
	md *markdown.Markdown,
	az *alzlib.AlzLib,
	scope *memberScope,
) *markdown.Markdown {
	archs := scope.keep(architectureKind, az.Architectures())
	if len(archs) == 0 {
		return md
	}

	md = md.H2("Architectures").LF().
		PlainText("The following architectures are available in this library, please note that the diagrams denote " +
			"the management group display name and, in brackets, the associated archetypes:").
		LF()
	for _, a := range archs {
		md = alzlibReadmeMdArchitecture(md, az.Architecture(a))
	}

	return md
}

func alzlibReadmeMdArchetypes(
	md *markdown.Markdown,
	az *alzlib.AlzLib,
	scope *memberScope,
) *markdown.Markdown {
	archetypes := scope.keep(archetypeKind, az.Archetypes())
	if len(archetypes) == 0 {
		return md
	}

	md = md.H2("Archetypes").LF()

	for _, a := range archetypes {
		if ovr, ok := scope.archetypeOverride(a); ok {
			md = alzlibReadmeMdArchetypeOverride(md, a, ovr, scope)

			continue
		}

		archetype := az.Archetype(a)
		pds := archetype.PolicyDefinitions.ToSlice()
		slices.Sort(pds)

		psds := archetype.PolicySetDefinitions.ToSlice()
		slices.Sort(psds)

		rds := archetype.RoleDefinitions.ToSlice()
		slices.Sort(rds)

		pas := archetype.PolicyAssignments.ToSlice()
		slices.Sort(pas)

		if len(pds) > 0 || len(psds) > 0 || len(pas) > 0 || len(rds) > 0 {
			md = md.H3("archetype `" + archetype.Name() + "`").LF()
			if len(pds) > 0 {
				md.H4(a+" policy definitions").LF().
					Details(fmt.Sprintf("%d policy definitions", archetype.PolicyDefinitions.Cardinality()),
						"\n- "+strings.Join(pds, "\n- ")).
					LF()
			}

			if len(psds) > 0 {
				md = md.H4(a+" policy set definitions").LF().
					Details(fmt.Sprintf("%d policy set definitions", archetype.PolicySetDefinitions.Cardinality()),
						"\n- "+strings.Join(psds, "\n- ")).
					LF()
			}

			if len(pas) > 0 {
				md = md.H4(a+" policy assignments").LF().
					Details(fmt.Sprintf("%d policy assignments", archetype.PolicyAssignments.Cardinality()),
						"\n- "+strings.Join(pas, "\n- ")).
					LF()
			}

			if len(rds) > 0 {
				md = md.H4(a+" role definitions").LF().
					Details(fmt.Sprintf("%d role definitions", archetype.RoleDefinitions.Cardinality()),
						"\n- "+strings.Join(rds, "\n- ")).
					LF()
			}
		}
	}

	return md
}

// alzlibReadmeMdArchetypeOverride documents an archetype override that the member declares as its
// base archetype and the changes that it makes, rather than all the assets that it inherits.
func alzlibReadmeMdArchetypeOverride(
	md *markdown.Markdown,
	name string,
	ovr *processor.LibArchetypeOverride,
	scope *memberScope,
) *markdown.Markdown {
	md = md.H3("archetype `" + name + "`").LF()

	base := "archetype `" + ovr.BaseArchetype + "`"
	if !scope.declared[archetypeKind].Contains(ovr.BaseArchetype) {
		base += " (from a dependency)"
	}

	changes := []struct {
		assets   string
		toAdd    mapset.Set[string]
		toRemove mapset.Set[string]
	}{
		{"policy definitions", ovr.PolicyDefinitionsToAdd, ovr.PolicyDefinitionsToRemove},
		{"policy set definitions", ovr.PolicySetDefinitionsToAdd, ovr.PolicySetDefinitionsToRemove},
		{"policy assignments", ovr.PolicyAssignmentsToAdd, ovr.PolicyAssignmentsToRemove},
		{"role definitions", ovr.RoleDefinitionsToAdd, ovr.RoleDefinitionsToRemove},
	}

	changed := false

	for _, c := range changes {
		if cardinality(c.toAdd) > 0 || cardinality(c.toRemove) > 0 {
			changed = true
		}
	}

	if !changed {
		return md.PlainTextf("Override of %s, without changes.", base).LF()
	}

	md = md.PlainTextf("Override of %s, with the following changes:", base).LF()

	for _, c := range changes {
		md = alzlibReadmeMdArchetypeOverrideChange(md, name+" "+c.assets+" to add", c.assets, c.toAdd)
		md = alzlibReadmeMdArchetypeOverrideChange(md, name+" "+c.assets+" to remove", c.assets, c.toRemove)
	}

	return md
}

func alzlibReadmeMdArchetypeOverrideChange(
	md *markdown.Markdown,
	heading, assets string,
	names mapset.Set[string],
) *markdown.Markdown {
	if cardinality(names) == 0 {
		return md
	}

	sorted := names.ToSlice()
	slices.Sort(sorted)

	return md.H4(heading).LF().
		Details(fmt.Sprintf("%d %s", len(sorted), assets), "\n- "+strings.Join(sorted, "\n- ")).
		LF()
}

// cardinality returns the number of items in the set, which may be nil.
func cardinality(s mapset.Set[string]) int {
	if s == nil {
		return 0
	}

	return s.Cardinality()
}

func alzlibReadmeMdContents(
	md *markdown.Markdown,
	az *alzlib.AlzLib,
	scope *memberScope,
) *markdown.Markdown {
	// With a scope, the lists only contain the assets of the member, not all the assets.
	prefix := "all "
	if scope != nil {
		prefix = ""
	}

	pds := scope.keep(policyDefinitionKind, az.PolicyDefinitions())
	psds := scope.keep(policySetDefinitionKind, az.PolicySetDefinitions())
	pas := scope.keep(policyAssignmentKind, az.PolicyAssignments())
	rds := scope.keep(roleDefinitionKind, az.RoleDefinitions())

	md = md.H2("Contents").LF()
	if scope != nil && len(pds)+len(psds)+len(pas)+len(rds) == 0 {
		md = md.PlainText("This library member does not declare any policy definitions, " +
			"policy set definitions, policy assignments or role definitions.").LF()
	}

	if len(pds) > 0 {
		md = md.H3(prefix+"policy definitions").LF().
			Details(fmt.Sprintf("%d policy definitions", len(pds)),
				"\n- "+strings.Join(pds, "\n- ")).
			LF()
	}

	if len(psds) > 0 {
		md = md.H3(prefix+"policy set definitions").LF().
			Details(fmt.Sprintf("%d policy set definitions", len(psds)),
				"\n- "+strings.Join(psds, "\n- ")).
			LF()
	}

	if len(pas) > 0 {
		md = md.H3(prefix+"policy assignments").LF().
			Details(fmt.Sprintf("%d policy assignments", len(pas)),
				"\n- "+strings.Join(pas, "\n- ")).
			LF()
	}

	if len(rds) > 0 {
		md = md.H3(prefix+"role definitions").LF().
			Details(fmt.Sprintf("%d role definitions", len(rds)),
				"\n- "+strings.Join(rds, "\n- ")).
			LF()
	}

	return md
}

func alzlibReadmeMdArchitecture(md *markdown.Markdown, a *alzlib.Architecture) *markdown.Markdown {
	return md.H3("architecture `"+a.Name()+"`").LF().
		Note("This hierarchy will be deployed as a child of the user-supplied root management group.").
		LF().
		CodeBlocks("mermaid", mermaidFromArchitecture(a)).LF()
}

func mermaidFromArchitecture(a *alzlib.Architecture) string {
	sb := strings.Builder{}
	sb.WriteString("flowchart TD\n")

	rootMgs := a.RootMgs()
	slices.SortFunc(rootMgs, sortFuncArchitectureManagementGroup)

	for _, mg := range rootMgs {
		mermaidFromArchitectureRecursion(&sb, mg)
	}

	return sb.String()
}

func mermaidFromArchitectureRecursion(sb *strings.Builder, mg *alzlib.ArchitectureManagementGroup) {
	archs := mg.Archetypes()
	archetypes := make([]string, len(archs))

	for i, a := range archs {
		archetypes[i] = a.Name()
	}

	archetypesStr := strings.Join(archetypes, ", ")
	fmtStr := `  %s["%s
(%s)"]
`
	fmt.Fprintf(sb, fmtStr, mg.ID(), mg.DisplayName(), archetypesStr)
	children := mg.Children()
	slices.SortFunc(children, sortFuncArchitectureManagementGroup)

	for _, child := range children {
		fmt.Fprintf(sb, "  %s --> %s\n", mg.ID(), child.ID())
		mermaidFromArchitectureRecursion(sb, child)
	}
}

// sortFuncArchitectureManagementGroup is a sort function for alzlib.ArchitectureManagementGroup for
// use in
// slices.SortFunc.
func sortFuncArchitectureManagementGroup(a, b *alzlib.ArchitectureManagementGroup) int {
	if a.ID() < b.ID() {
		return -1
	}

	if a.ID() > b.ID() {
		return 1
	}

	return 0
}

// func metadataDependenciesToAlzlibProviderLibRefs(deps alzlib.LibraryReferences) string {
// 	sb := strings.Builder{}
// 	if len(deps) == 0 {
// 		return sb.String()
// 	}
// 	for _, dep := range deps {
// 		switch d := dep.(type) {
// 		case *alzlib.AlzLibraryReference:
// 			sb.WriteString("\n    {\n")
// 			sb.WriteString(fmt.Sprintf("      path = \"%s\"\n", d.Path()))
// 			sb.WriteString(fmt.Sprintf("      ref  = \"%s\"\n", d.Ref()))
// 			sb.WriteString("    }\n")
// 		case *alzlib.CustomLibraryReference:
// 			sb.WriteString("\n    {\n")
// 			sb.WriteString(fmt.Sprintf("      custom_url = \"%s\"\n", d.String()))
// 			sb.WriteString("    }\n")
// 		}

// 	}
// 	return sb.String()
// }

func alzlibReadmeMdPolicyDefaultValues(
	md *markdown.Markdown,
	az *alzlib.AlzLib,
	scope *memberScope,
) *markdown.Markdown {
	pdvs := scope.keep(policyDefaultValueKind, az.PolicyDefaultValues())
	if len(pdvs) == 0 {
		return md
	}

	md = md.H2("Policy Default Values").
		LF().
		PlainText("The following policy default values are available in this library:").
		LF()
	for _, pdv := range pdvs {
		md = md.H3("default name `" + pdv + "`").LF()
		desc := az.PolicyDefaultValue(pdv).Description()

		if desc != "" {
			md = md.PlainText(desc).LF()
		}

		t := markdown.TableSet{
			Header: []string{"Assignment", "Parameter Names"},
			Rows:   [][]string{},
		}
		for _, assignment := range az.PolicyDefaultValue(pdv).Assignments() {
			t.Rows = append(
				t.Rows,
				[]string{
					assignment,
					strings.Join(az.PolicyDefaultValue(pdv).AssignmentParameters(assignment), ", "),
				},
			)
		}

		md = md.Table(t).LF()
	}

	return md
}
