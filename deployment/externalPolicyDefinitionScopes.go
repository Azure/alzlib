// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

package deployment

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/Azure/alzlib"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/resources/armpolicy"
	mapset "github.com/deckarep/golang-set/v2"
)

// ExternalPolicyDefinitionScopes describes the management groups in which custom policy definitions
// and policy set definitions already exist when the hierarchy does not deploy them, for example
// because another deployment manages a parent management group.
//
// The hierarchy uses them to resolve the references to these definitions: the policyDefinitionId of
// the policy assignments, and the policy definition references of the policy set definitions, that
// it deploys. A definition named in PolicyDefinitions or PolicySetDefinitions is always resolved to
// its management group, even if the hierarchy deploys a definition with the same name: a deployment
// that deploys copies of the definitions can then move its references to them first, and stop
// deploying the copies afterwards, when nothing references them any more. Otherwise, a definition
// that the hierarchy deploys, at the management group of the reference or at one of its parents, is
// preferred to DefaultManagementGroupID.
//
// The definitions must exist in the library, so that their parameters and role definitions are
// known. The values are management group IDs, not resource IDs.
type ExternalPolicyDefinitionScopes struct {
	// DefaultManagementGroupID is the management group of any custom policy definition or policy set
	// definition that the hierarchy does not deploy and that is not in PolicyDefinitions or
	// PolicySetDefinitions. Typically, it is the external parent management group of the
	// architecture. Built-in definitions are never resolved to it. An empty value disables it.
	DefaultManagementGroupID string
	// PolicyDefinitions maps the names of policy definitions to the management group in which they
	// exist. A named policy definition is preferred to one that the hierarchy deploys.
	PolicyDefinitions map[string]string
	// PolicySetDefinitions maps the names of policy set definitions to the management group in which
	// they exist. A named policy set definition is preferred to one that the hierarchy deploys.
	PolicySetDefinitions map[string]string
}

// HierarchyOption configures a Hierarchy. See NewHierarchy.
type HierarchyOption func(*Hierarchy)

// WithExternalPolicyDefinitionScopes sets the management groups in which the custom policy
// definitions and policy set definitions that the hierarchy does not deploy exist.
// FromArchitecture validates them.
func WithExternalPolicyDefinitionScopes(scopes ExternalPolicyDefinitionScopes) HierarchyOption {
	return func(h *Hierarchy) {
		h.externalScopes = ExternalPolicyDefinitionScopes{
			DefaultManagementGroupID: scopes.DefaultManagementGroupID,
			PolicyDefinitions:        maps.Clone(scopes.PolicyDefinitions),
			PolicySetDefinitions:     maps.Clone(scopes.PolicySetDefinitions),
		}
	}
}

// validate checks the management group IDs, and that each named definition is a custom definition
// in the library.
func (s ExternalPolicyDefinitionScopes) validate(az *alzlib.AlzLib) error {
	var errs []error

	if s.DefaultManagementGroupID != "" {
		if err := checkManagementGroupID(s.DefaultManagementGroupID); err != nil {
			errs = append(errs, fmt.Errorf("default management group: %w", err))
		}
	}

	for _, name := range slices.Sorted(maps.Keys(s.PolicyDefinitions)) {
		if err := checkManagementGroupID(s.PolicyDefinitions[name]); err != nil {
			errs = append(errs, fmt.Errorf("policy definition `%s`: %w", name, err))
		}

		pd := az.PolicyDefinition(name, nil)

		switch {
		case pd == nil:
			errs = append(errs, fmt.Errorf("policy definition `%s` does not exist in the library", name))
		case pd.Properties != nil && isBuiltInPolicyType(pd.Properties.PolicyType):
			errs = append(errs, fmt.Errorf("policy definition `%s` is a built-in definition", name))
		}
	}

	for _, name := range slices.Sorted(maps.Keys(s.PolicySetDefinitions)) {
		if err := checkManagementGroupID(s.PolicySetDefinitions[name]); err != nil {
			errs = append(errs, fmt.Errorf("policy set definition `%s`: %w", name, err))
		}

		psd := az.PolicySetDefinition(name, nil)

		switch {
		case psd == nil:
			errs = append(errs, fmt.Errorf("policy set definition `%s` does not exist in the library", name))
		case psd.Properties != nil && isBuiltInPolicyType(psd.Properties.PolicyType):
			errs = append(errs, fmt.Errorf("policy set definition `%s` is a built-in definition", name))
		}
	}

	return errors.Join(errs...)
}

// checkManagementGroupID returns an error if the value cannot be a management group ID.
func checkManagementGroupID(id string) error {
	switch {
	case id == "":
		return errors.New("the management group ID is empty")
	case strings.Contains(id, "/"):
		return fmt.Errorf(
			"`%s` is not a management group ID, use the name of the management group rather than its resource ID",
			id,
		)
	}

	return nil
}

// isBuiltInPolicyType returns true for the policy types that Azure provides at the tenant scope.
// Library definitions are custom, whether or not they set the policy type.
func isBuiltInPolicyType(pt *armpolicy.PolicyType) bool {
	return pt != nil && (*pt == armpolicy.PolicyTypeBuiltIn || *pt == armpolicy.PolicyTypeStatic)
}

// namesExternalPolicyDefinition returns true if PolicyDefinitions names the policy definition. The
// references to it are then resolved to the named management group, even if the hierarchy deploys a
// policy definition with the same name.
func (h *Hierarchy) namesExternalPolicyDefinition(name string) bool {
	if h == nil {
		return false
	}

	_, ok := h.externalScopes.PolicyDefinitions[name]

	return ok
}

// namesExternalPolicySetDefinition returns true if PolicySetDefinitions names the policy set
// definition. The references to it are then resolved to the named management group, even if the
// hierarchy deploys a policy set definition with the same name.
func (h *Hierarchy) namesExternalPolicySetDefinition(name string) bool {
	if h == nil {
		return false
	}

	_, ok := h.externalScopes.PolicySetDefinitions[name]

	return ok
}

// externalPolicyDefinitionManagementGroup returns the management group in which an external policy
// definition exists, if it is known: the one that PolicyDefinitions names, or else the default
// management group for a custom definition. It is used for a named policy definition, and for one
// that the hierarchy does not deploy.
func (h *Hierarchy) externalPolicyDefinitionManagementGroup(name string, version *string) (string, bool) {
	if h == nil {
		return "", false
	}

	if id, ok := h.externalScopes.PolicyDefinitions[name]; ok {
		return id, true
	}

	if h.externalScopes.DefaultManagementGroupID == "" || h.alzlib == nil {
		return "", false
	}

	pd := h.alzlib.PolicyDefinition(name, version)
	if pd == nil || pd.Properties == nil || isBuiltInPolicyType(pd.Properties.PolicyType) {
		return "", false
	}

	return h.externalScopes.DefaultManagementGroupID, true
}

// externalPolicySetDefinitionManagementGroup returns the management group in which an external policy
// set definition exists, if it is known: the one that PolicySetDefinitions names, or else the default
// management group for a custom definition. It is used for a named policy set definition, and for
// one that the hierarchy does not deploy.
func (h *Hierarchy) externalPolicySetDefinitionManagementGroup(name string, version *string) (string, bool) {
	if h == nil {
		return "", false
	}

	if id, ok := h.externalScopes.PolicySetDefinitions[name]; ok {
		return id, true
	}

	if h.externalScopes.DefaultManagementGroupID == "" || h.alzlib == nil {
		return "", false
	}

	psd := h.alzlib.PolicySetDefinition(name, version)
	if psd == nil || psd.Properties == nil || isBuiltInPolicyType(psd.Properties.PolicyType) {
		return "", false
	}

	return h.externalScopes.DefaultManagementGroupID, true
}

// checkExternalManagementGroup returns an error if the management group of an external definition
// is in the hierarchy, but is neither this management group nor one of its parents. Azure only allows
// a definition to be referenced from the management group in which it exists, or from its children.
func (mg *HierarchyManagementGroup) checkExternalManagementGroup(id string) error {
	if id == mg.id || mg.HasParent(id) {
		return nil
	}

	_, added := mg.hierarchy.mgs[id]
	if added || (mg.hierarchy.architectureMgs != nil && mg.hierarchy.architectureMgs.Contains(id)) {
		return fmt.Errorf(
			"management group `%s` is in the hierarchy, but it is not `%s` or one of its parents",
			id,
			mg.id,
		)
	}

	return nil
}

// architectureManagementGroupIDs returns the IDs of the given management groups and their
// descendants.
func architectureManagementGroupIDs(mgs []*alzlib.ArchitectureManagementGroup) mapset.Set[string] {
	res := mapset.NewThreadUnsafeSet[string]()

	for _, mg := range mgs {
		res.Add(mg.ID())
		res = res.Union(architectureManagementGroupIDs(mg.Children()))
	}

	return res
}
