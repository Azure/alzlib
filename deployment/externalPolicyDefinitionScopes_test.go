// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

package deployment

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/Azure/alzlib"
	"github.com/Azure/alzlib/assets"
	"github.com/Azure/alzlib/to"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/resources/armpolicy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The fixtures reproduce https://github.com/Azure/Azure-Landing-Zones/issues/4052: a deployment
// manages a child management group and assigns custom definitions that another deployment deploys
// at the parent management group. Both deployments use the same library.
const (
	extTestPdName         = "ext-pd"
	extTestPsdName        = "ext-psd"
	extTestOwnPsdName     = "own-psd"
	extTestBuiltInPdName  = "00000000-0000-0000-0000-0000000000a1"
	extTestBuiltInPsdName = "00000000-0000-0000-0000-0000000000b1"
	extTestParentMg       = "mg-root"
	extTestChildMg        = "mg-child"
	extTestOtherMg        = "mg-other"
	extTestPlaceholderMg  = "placeholder"
	extTestTenantPdIDFmt  = "/providers/Microsoft.Authorization/policyDefinitions/%s"
	extTestTenantPsdIDFmt = "/providers/Microsoft.Authorization/policySetDefinitions/%s"
)

func newExtTestPolicyDefinition(name string, policyType armpolicy.PolicyType) *assets.PolicyDefinition {
	return assets.NewPolicyDefinition(armpolicy.Definition{
		Name: to.Ptr(name),
		Type: to.Ptr("Microsoft.Authorization/policyDefinitions"),
		Properties: &armpolicy.DefinitionProperties{
			PolicyType: to.Ptr(policyType),
			PolicyRule: map[string]any{
				"if":   map[string]any{"field": "type", "equals": "Microsoft.Network/virtualNetworks"},
				"then": map[string]any{"effect": "audit"},
			},
		},
	})
}

func newExtTestPolicySetDefinition(
	name string, policyType armpolicy.PolicyType, memberIDs ...string,
) *assets.PolicySetDefinition {
	refs := make([]*armpolicy.DefinitionReference, len(memberIDs))
	for i, id := range memberIDs {
		refs[i] = &armpolicy.DefinitionReference{
			PolicyDefinitionReferenceID: to.Ptr(fmt.Sprintf("member%d", i)),
			PolicyDefinitionID:          to.Ptr(id),
		}
	}

	return assets.NewPolicySetDefinition(armpolicy.SetDefinition{
		Name: to.Ptr(name),
		Type: to.Ptr("Microsoft.Authorization/policySetDefinitions"),
		Properties: &armpolicy.SetDefinitionProperties{
			PolicyType:        to.Ptr(policyType),
			PolicyDefinitions: refs,
		},
	})
}

func newExtTestAssignment(name, policyDefinitionID string) *assets.PolicyAssignment {
	return assets.NewPolicyAssignment(armpolicy.Assignment{
		Name: to.Ptr(name),
		Type: to.Ptr("Microsoft.Authorization/policyAssignments"),
		Properties: &armpolicy.AssignmentProperties{
			PolicyDefinitionID: to.Ptr(policyDefinitionID),
		},
	})
}

// newExtTestAlzLib returns a library with the custom definitions of the other deployment, a policy
// set definition of this deployment with a custom and a built-in member, built-in definitions, and
// assignments that reference each of them, with the reference formats found in libraries.
func newExtTestAlzLib(t *testing.T) *alzlib.AlzLib {
	t.Helper()

	az := alzlib.NewAlzLib(nil)
	require.NoError(t, az.AddPolicyDefinitions(
		newExtTestPolicyDefinition(extTestPdName, armpolicy.PolicyTypeCustom),
		newExtTestPolicyDefinition(extTestBuiltInPdName, armpolicy.PolicyTypeBuiltIn),
	))
	require.NoError(t, az.AddPolicySetDefinitions(
		newExtTestPolicySetDefinition(extTestPsdName, armpolicy.PolicyTypeCustom,
			fmt.Sprintf(PolicyDefinitionIDFmt, extTestPlaceholderMg, extTestPdName)),
		newExtTestPolicySetDefinition(extTestOwnPsdName, armpolicy.PolicyTypeCustom,
			fmt.Sprintf(PolicyDefinitionIDFmt, extTestPlaceholderMg, extTestPdName),
			fmt.Sprintf(extTestTenantPdIDFmt, extTestBuiltInPdName)),
		newExtTestPolicySetDefinition(extTestBuiltInPsdName, armpolicy.PolicyTypeBuiltIn,
			fmt.Sprintf(extTestTenantPdIDFmt, extTestBuiltInPdName)),
	))
	require.NoError(t, az.AddPolicyAssignments(
		newExtTestAssignment("Assign-Ext-Set", fmt.Sprintf(PolicySetDefinitionIDFmt, extTestPlaceholderMg, extTestPsdName)),
		newExtTestAssignment("Assign-Tenant-Set", fmt.Sprintf(extTestTenantPsdIDFmt, extTestPsdName)),
		newExtTestAssignment("Assign-Ext-Def", fmt.Sprintf(PolicyDefinitionIDFmt, extTestPlaceholderMg, extTestPdName)),
		newExtTestAssignment("Assign-BuiltIn", fmt.Sprintf(extTestTenantPsdIDFmt, extTestBuiltInPsdName)),
	))

	return az
}

// newExtTestArchetype returns the archetype of the child management group: it assigns all the
// definitions, deploys its own policy set definition, and the given copies of the definitions of the
// other deployment.
func newExtTestArchetype(definitions, setDefinitions []string) *alzlib.Archetype {
	arch := alzlib.NewArchetype("child")
	arch.PolicyAssignments.Append("Assign-Ext-Set", "Assign-Tenant-Set", "Assign-Ext-Def", "Assign-BuiltIn")
	arch.PolicyDefinitions.Append(definitions...)
	arch.PolicySetDefinitions.Add(extTestOwnPsdName)
	arch.PolicySetDefinitions.Append(setDefinitions...)

	return arch
}

func newExtTestChildRequest(
	parentID string, parentIsExternal bool, definitions, setDefinitions []string,
) managementGroupAddRequest {
	return managementGroupAddRequest{
		id:               extTestChildMg,
		displayName:      extTestChildMg,
		parentID:         parentID,
		parentIsExternal: parentIsExternal,
		archetypes:       []*alzlib.Archetype{newExtTestArchetype(definitions, setDefinitions)},
		location:         eastUSLocation,
	}
}

func extTestMemberIDs(psd *assets.PolicySetDefinition) []string {
	res := make([]string, 0, len(psd.Properties.PolicyDefinitions))
	for _, ref := range psd.Properties.PolicyDefinitions {
		res = append(res, *ref.PolicyDefinitionID)
	}

	return res
}

// TestExternalPolicyDefinitionScopes asserts how the references of the policy assignments, and the
// members of the policy set definitions, of a management group are resolved.
func TestExternalPolicyDefinitionScopes(t *testing.T) {
	t.Parallel()

	placeholderPsd := fmt.Sprintf(PolicySetDefinitionIDFmt, extTestPlaceholderMg, extTestPsdName)
	placeholderPd := fmt.Sprintf(PolicyDefinitionIDFmt, extTestPlaceholderMg, extTestPdName)
	tenantPsd := fmt.Sprintf(extTestTenantPsdIDFmt, extTestPsdName)
	builtInPsd := fmt.Sprintf(extTestTenantPsdIDFmt, extTestBuiltInPsdName)
	builtInPd := fmt.Sprintf(extTestTenantPdIDFmt, extTestBuiltInPdName)

	tcs := []struct {
		name                 string
		opts                 []HierarchyOption
		deployDefinitions    []string
		deploySetDefinitions []string
		assignments          map[string]string
		members              []string
	}{
		{
			name: "without scopes the references are unchanged",
			assignments: map[string]string{
				"Assign-Ext-Set":    placeholderPsd,
				"Assign-Tenant-Set": tenantPsd,
				"Assign-Ext-Def":    placeholderPd,
				"Assign-BuiltIn":    builtInPsd,
			},
			members: []string{placeholderPd, builtInPd},
		},
		{
			name: "the default management group is used for custom definitions only",
			opts: []HierarchyOption{WithExternalPolicyDefinitionScopes(ExternalPolicyDefinitionScopes{
				DefaultManagementGroupID: extTestParentMg,
			})},
			assignments: map[string]string{
				"Assign-Ext-Set":    fmt.Sprintf(PolicySetDefinitionIDFmt, extTestParentMg, extTestPsdName),
				"Assign-Tenant-Set": fmt.Sprintf(PolicySetDefinitionIDFmt, extTestParentMg, extTestPsdName),
				"Assign-Ext-Def":    fmt.Sprintf(PolicyDefinitionIDFmt, extTestParentMg, extTestPdName),
				"Assign-BuiltIn":    builtInPsd,
			},
			members: []string{fmt.Sprintf(PolicyDefinitionIDFmt, extTestParentMg, extTestPdName), builtInPd},
		},
		{
			name: "a named definition is preferred to the default management group",
			opts: []HierarchyOption{WithExternalPolicyDefinitionScopes(ExternalPolicyDefinitionScopes{
				DefaultManagementGroupID: extTestParentMg,
				PolicySetDefinitions:     map[string]string{extTestPsdName: extTestOtherMg},
			})},
			assignments: map[string]string{
				"Assign-Ext-Set":    fmt.Sprintf(PolicySetDefinitionIDFmt, extTestOtherMg, extTestPsdName),
				"Assign-Tenant-Set": fmt.Sprintf(PolicySetDefinitionIDFmt, extTestOtherMg, extTestPsdName),
				"Assign-Ext-Def":    fmt.Sprintf(PolicyDefinitionIDFmt, extTestParentMg, extTestPdName),
				"Assign-BuiltIn":    builtInPsd,
			},
			members: []string{fmt.Sprintf(PolicyDefinitionIDFmt, extTestParentMg, extTestPdName), builtInPd},
		},
		{
			name: "named definitions without a default management group",
			opts: []HierarchyOption{WithExternalPolicyDefinitionScopes(ExternalPolicyDefinitionScopes{
				PolicyDefinitions: map[string]string{extTestPdName: extTestOtherMg},
			})},
			assignments: map[string]string{
				"Assign-Ext-Set":    placeholderPsd,
				"Assign-Tenant-Set": tenantPsd,
				"Assign-Ext-Def":    fmt.Sprintf(PolicyDefinitionIDFmt, extTestOtherMg, extTestPdName),
				"Assign-BuiltIn":    builtInPsd,
			},
			members: []string{fmt.Sprintf(PolicyDefinitionIDFmt, extTestOtherMg, extTestPdName), builtInPd},
		},
		{
			name: "a definition that the hierarchy deploys is preferred to the default management group",
			opts: []HierarchyOption{WithExternalPolicyDefinitionScopes(ExternalPolicyDefinitionScopes{
				DefaultManagementGroupID: extTestParentMg,
			})},
			deployDefinitions:    []string{extTestPdName},
			deploySetDefinitions: []string{extTestPsdName},
			assignments: map[string]string{
				"Assign-Ext-Set":    fmt.Sprintf(PolicySetDefinitionIDFmt, extTestChildMg, extTestPsdName),
				"Assign-Tenant-Set": fmt.Sprintf(PolicySetDefinitionIDFmt, extTestChildMg, extTestPsdName),
				"Assign-Ext-Def":    fmt.Sprintf(PolicyDefinitionIDFmt, extTestChildMg, extTestPdName),
				"Assign-BuiltIn":    builtInPsd,
			},
			members: []string{fmt.Sprintf(PolicyDefinitionIDFmt, extTestChildMg, extTestPdName), builtInPd},
		},
		{
			// A deployment that deploys copies moves its references to the named definitions first,
			// while it still deploys the copies, so that nothing references a copy when it is deleted.
			name: "a named definition is preferred to one that the hierarchy deploys",
			opts: []HierarchyOption{WithExternalPolicyDefinitionScopes(ExternalPolicyDefinitionScopes{
				DefaultManagementGroupID: extTestParentMg,
				PolicyDefinitions:        map[string]string{extTestPdName: extTestOtherMg},
				PolicySetDefinitions:     map[string]string{extTestPsdName: extTestOtherMg},
			})},
			deployDefinitions:    []string{extTestPdName},
			deploySetDefinitions: []string{extTestPsdName},
			assignments: map[string]string{
				"Assign-Ext-Set":    fmt.Sprintf(PolicySetDefinitionIDFmt, extTestOtherMg, extTestPsdName),
				"Assign-Tenant-Set": fmt.Sprintf(PolicySetDefinitionIDFmt, extTestOtherMg, extTestPsdName),
				"Assign-Ext-Def":    fmt.Sprintf(PolicyDefinitionIDFmt, extTestOtherMg, extTestPdName),
				"Assign-BuiltIn":    builtInPsd,
			},
			members: []string{fmt.Sprintf(PolicyDefinitionIDFmt, extTestOtherMg, extTestPdName), builtInPd},
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			h := NewHierarchy(newExtTestAlzLib(t), tc.opts...)

			mg, err := h.addManagementGroup(
				context.Background(),
				newExtTestChildRequest(extTestParentMg, true, tc.deployDefinitions, tc.deploySetDefinitions),
			)
			require.NoError(t, err)

			for name, want := range tc.assignments {
				require.Contains(t, mg.policyAssignments, name)
				assert.Equal(t, want, *mg.policyAssignments[name].Properties.PolicyDefinitionID, name)
			}

			require.Contains(t, mg.policySetDefinitions, extTestOwnPsdName)
			assert.Equal(t, tc.members, extTestMemberIDs(mg.policySetDefinitions[extTestOwnPsdName]))

			for _, name := range tc.deployDefinitions {
				assert.Contains(t, mg.policyDefinitions, name, "the hierarchy still deploys the definition")
			}

			for _, name := range tc.deploySetDefinitions {
				assert.Contains(t, mg.policySetDefinitions, name, "the hierarchy still deploys the set definition")
			}
		})
	}
}

// TestExternalPolicyDefinitionScopesParentInHierarchy asserts that an external definition can exist
// in a parent management group of the hierarchy that does not deploy it, but not in another
// management group of the hierarchy.
func TestExternalPolicyDefinitionScopesParentInHierarchy(t *testing.T) {
	t.Parallel()

	tcs := []struct {
		name        string
		external    string
		errContains string
	}{
		{
			name:     "parent",
			external: extTestParentMg,
		},
		{
			name:        "sibling",
			external:    "mg-sibling",
			errContains: "management group `mg-sibling` is in the hierarchy, but it is not `mg-child` or one of its parents",
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			h := NewHierarchy(newExtTestAlzLib(t), WithExternalPolicyDefinitionScopes(ExternalPolicyDefinitionScopes{
				DefaultManagementGroupID: tc.external,
			}))

			for _, req := range []managementGroupAddRequest{
				{id: extTestParentMg, parentID: "tenant", parentIsExternal: true, exists: true},
				{id: "mg-sibling", parentID: extTestParentMg},
			} {
				req.displayName = req.id
				req.archetypes = []*alzlib.Archetype{alzlib.NewArchetype("empty")}
				_, err := h.addManagementGroup(context.Background(), req)
				require.NoError(t, err)
			}

			mg, err := h.addManagementGroup(context.Background(), newExtTestChildRequest(extTestParentMg, false, nil, nil))
			if tc.errContains != "" {
				require.ErrorContains(t, err, tc.errContains)

				return
			}

			require.NoError(t, err)
			assert.Equal(t,
				fmt.Sprintf(PolicySetDefinitionIDFmt, tc.external, extTestPsdName),
				*mg.policyAssignments["Assign-Ext-Set"].Properties.PolicyDefinitionID,
			)
		})
	}
}

// TestExternalPolicyDefinitionScopesValidate asserts that the scopes only accept custom definitions
// of the library and management group IDs.
func TestExternalPolicyDefinitionScopesValidate(t *testing.T) {
	t.Parallel()

	tcs := []struct {
		name        string
		scopes      ExternalPolicyDefinitionScopes
		errContains []string
	}{
		{
			name: "valid",
			scopes: ExternalPolicyDefinitionScopes{
				DefaultManagementGroupID: extTestParentMg,
				PolicyDefinitions:        map[string]string{extTestPdName: extTestParentMg},
				PolicySetDefinitions:     map[string]string{extTestPsdName: extTestOtherMg},
			},
		},
		{
			name: "definitions that are not in the library",
			scopes: ExternalPolicyDefinitionScopes{
				PolicyDefinitions:    map[string]string{"missing-pd": extTestParentMg},
				PolicySetDefinitions: map[string]string{"missing-psd": extTestParentMg},
			},
			errContains: []string{
				"policy definition `missing-pd` does not exist in the library",
				"policy set definition `missing-psd` does not exist in the library",
			},
		},
		{
			name: "built-in definitions",
			scopes: ExternalPolicyDefinitionScopes{
				PolicyDefinitions:    map[string]string{extTestBuiltInPdName: extTestParentMg},
				PolicySetDefinitions: map[string]string{extTestBuiltInPsdName: extTestParentMg},
			},
			errContains: []string{
				"policy definition `" + extTestBuiltInPdName + "` is a built-in definition",
				"policy set definition `" + extTestBuiltInPsdName + "` is a built-in definition",
			},
		},
		{
			name: "values that are not management group IDs",
			scopes: ExternalPolicyDefinitionScopes{
				DefaultManagementGroupID: fmt.Sprintf(ManagementGroupIDFmt, extTestParentMg),
				PolicyDefinitions:        map[string]string{extTestPdName: ""},
				PolicySetDefinitions: map[string]string{
					extTestPsdName: fmt.Sprintf(ManagementGroupIDFmt, extTestParentMg),
				},
			},
			errContains: []string{
				"default management group: `/providers/Microsoft.Management/managementGroups/mg-root` is not a management group ID",
				"policy definition `ext-pd`: the management group ID is empty",
				"policy set definition `ext-psd`: `/providers/Microsoft.Management/managementGroups/mg-root` is not a management group ID",
			},
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			err := tc.scopes.validate(newExtTestAlzLib(t))
			if len(tc.errContains) == 0 {
				require.NoError(t, err)

				return
			}

			require.Error(t, err)

			for _, want := range tc.errContains {
				require.ErrorContains(t, err, want)
			}
		})
	}
}

// TestFromArchitectureExternalPolicyDefinitionScopes builds the hierarchy from a library, as the
// provider does.
func TestFromArchitectureExternalPolicyDefinitionScopes(t *testing.T) {
	t.Parallel()

	libPath := filepath.Join("..", "testdata", "externalpolicydefinitions")
	placeholderPd := fmt.Sprintf(PolicyDefinitionIDFmt, extTestPlaceholderMg, extTestPdName)

	tcs := []struct {
		name             string
		architecture     string
		externalParentID string
		opts             []HierarchyOption
		assignments      map[string]string
		member           string
		errContains      []string
	}{
		{
			name:             "without scopes the references are unchanged",
			architecture:     "child",
			externalParentID: extTestParentMg,
			assignments: map[string]string{
				"Assign-Ext-Set":    fmt.Sprintf(PolicySetDefinitionIDFmt, extTestPlaceholderMg, extTestPsdName),
				"Assign-Tenant-Set": fmt.Sprintf(extTestTenantPsdIDFmt, extTestPsdName),
				"Assign-Ext-Def":    placeholderPd,
			},
			member: placeholderPd,
		},
		{
			name:             "the external parent management group as the default",
			architecture:     "child",
			externalParentID: extTestParentMg,
			opts: []HierarchyOption{WithExternalPolicyDefinitionScopes(ExternalPolicyDefinitionScopes{
				DefaultManagementGroupID: extTestParentMg,
			})},
			assignments: map[string]string{
				"Assign-Ext-Set":    fmt.Sprintf(PolicySetDefinitionIDFmt, extTestParentMg, extTestPsdName),
				"Assign-Tenant-Set": fmt.Sprintf(PolicySetDefinitionIDFmt, extTestParentMg, extTestPsdName),
				"Assign-Ext-Def":    fmt.Sprintf(PolicyDefinitionIDFmt, extTestParentMg, extTestPdName),
			},
			member: fmt.Sprintf(PolicyDefinitionIDFmt, extTestParentMg, extTestPdName),
		},
		{
			name:             "a parent management group of the hierarchy that exists",
			architecture:     "nested",
			externalParentID: "tenant",
			opts: []HierarchyOption{WithExternalPolicyDefinitionScopes(ExternalPolicyDefinitionScopes{
				DefaultManagementGroupID: extTestParentMg,
			})},
			assignments: map[string]string{
				"Assign-Ext-Set": fmt.Sprintf(PolicySetDefinitionIDFmt, extTestParentMg, extTestPsdName),
			},
			member: fmt.Sprintf(PolicyDefinitionIDFmt, extTestParentMg, extTestPdName),
		},
		{
			name:             "a child management group that is added later",
			architecture:     "nested",
			externalParentID: "tenant",
			opts: []HierarchyOption{WithExternalPolicyDefinitionScopes(ExternalPolicyDefinitionScopes{
				PolicySetDefinitions: map[string]string{extTestPsdName: "mg-grandchild"},
			})},
			errContains: []string{
				"policy assignment Assign-",
				"management group `mg-grandchild` is in the hierarchy, but it is not `mg-child` or one of its parents",
			},
		},
		{
			name:             "invalid scopes",
			architecture:     "child",
			externalParentID: extTestParentMg,
			opts: []HierarchyOption{WithExternalPolicyDefinitionScopes(ExternalPolicyDefinitionScopes{
				PolicySetDefinitions: map[string]string{"missing-psd": extTestParentMg},
			})},
			errContains: []string{
				"checking the external policy definition scopes",
				"policy set definition `missing-psd` does not exist in the library",
			},
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			az := alzlib.NewAlzLib(nil)
			require.NoError(t, az.Init(
				context.Background(), alzlib.NewCustomLibraryReferenceFromFS(libPath, os.DirFS(libPath)),
			))

			h := NewHierarchy(az, tc.opts...)

			err := h.FromArchitecture(context.Background(), tc.architecture, tc.externalParentID, eastUSLocation)
			if len(tc.errContains) > 0 {
				require.Error(t, err)

				for _, want := range tc.errContains {
					require.ErrorContains(t, err, want)
				}

				return
			}

			require.NoError(t, err)

			mg := h.ManagementGroup(extTestChildMg)
			require.NotNil(t, mg)

			for name, want := range tc.assignments {
				require.Contains(t, mg.policyAssignments, name)
				assert.Equal(t, want, *mg.policyAssignments[name].Properties.PolicyDefinitionID, name)
			}

			require.Contains(t, mg.policySetDefinitions, extTestOwnPsdName)
			assert.Equal(t, []string{tc.member}, extTestMemberIDs(mg.policySetDefinitions[extTestOwnPsdName]))
		})
	}
}
