// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

package doc

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/Azure/alzlib"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// cmdTestdata holds the fixtures that are shared with the alzlibtool command tests.
const cmdTestdata = "../../cmd/alzlibtool/command/testdata"

func TestAlzlibReadmeMd(t *testing.T) {
	ctx := context.Background()
	lib := alzlib.NewAlzLibraryReference("platform/alz", "2024.07.02")
	_, err := lib.Fetch(ctx, "0")
	require.NoError(t, err)

	var buf bytes.Buffer

	err = AlzlibReadmeMd(ctx, &buf, lib)
	t.Log(buf.String())
	require.NoError(t, err)
}

// TestAlzlibReadmeMdWithOptionsNilMatchesDefault pins that the original entry point keeps its
// exact behaviour now that it delegates to the options-aware one.
func TestAlzlibReadmeMdWithOptionsNilMatchesDefault(t *testing.T) {
	ctx := context.Background()
	lib := alzlib.NewCustomLibraryReference("../../testdata/simple")
	_, err := lib.Fetch(ctx, "simple")
	require.NoError(t, err)

	var withDefaults, withNilOptions bytes.Buffer

	require.NoError(t, AlzlibReadmeMd(ctx, &withDefaults, lib))
	require.NoError(t, AlzlibReadmeMdWithOptions(ctx, &withNilOptions, nil, lib))

	require.Equal(t, withDefaults.String(), withNilOptions.String())
}

// TestAlzlibMemberReadmeMdWithOptions documents a member that customizes its dependency, like
// the lib folder of the accelerator. The libraries are in the order of FetchWithDependencies.
func TestAlzlibMemberReadmeMdWithOptions(t *testing.T) {
	ctx := context.Background()
	libs := []alzlib.LibraryReference{
		alzlib.NewCustomLibraryReference(cmdTestdata + "/memberonly/dependency"),
		alzlib.NewCustomLibraryReference(cmdTestdata + "/memberonly/member"),
	}

	var buf bytes.Buffer

	require.NoError(t, AlzlibMemberReadmeMdWithOptions(ctx, &buf, nil, libs...))

	readme := buf.String()
	t.Log(readme)

	for _, want := range []string{
		"# memberonlymember (member-only member)",
		"This document only lists the assets that this library member declares.",
		"### architecture `member`",
		// The architecture still references the archetype of the dependency by name.
		"(other)",
		"### archetype `member`",
		"### default name `member-default`",
		"- member-pa",
		"- member-pd",
		// Overrides are documented as their changes, not as the assets that they inherit.
		"### archetype `base_custom`",
		"Override of archetype `base` (from a dependency), with the following changes:",
		"#### base_custom policy assignments to add",
		"#### base_custom policy assignments to remove",
		"- dependency-removed-pa",
		"### archetype `other_custom`",
		"Override of archetype `other` (from a dependency), without changes.",
	} {
		assert.Contains(t, readme, want)
	}

	for _, unwanted := range []string{
		"### architecture `dependency`",
		"### archetype `base`",
		"### archetype `other`",
		"#### base_custom policy definitions",
		"#### other_custom",
		"dependency-default",
		"dependency-pa",
		"dependency-pd",
		"dependency-role",
		"### all ",
	} {
		assert.NotContains(t, readme, unwanted)
	}
}

// TestAlzlibMemberReadmeMdWithOptionsWithoutDependencies documents a library that has no
// dependencies, so all its assets are its own.
func TestAlzlibMemberReadmeMdWithOptionsWithoutDependencies(t *testing.T) {
	ctx := context.Background()
	lib := alzlib.NewCustomLibraryReference("../../testdata/simple")

	var all, memberOnly bytes.Buffer

	require.NoError(t, AlzlibReadmeMd(ctx, &all, lib))
	require.NoError(t, AlzlibMemberReadmeMdWithOptions(ctx, &memberOnly, nil, lib))

	assert.Contains(t, memberOnly.String(), "Override of archetype `simple`, with the following changes:")

	_, allContents, found := strings.Cut(all.String(), "## Contents")
	require.True(t, found)

	_, memberContents, found := strings.Cut(memberOnly.String(), "## Contents")
	require.True(t, found)

	assert.Equal(t, strings.ReplaceAll(allContents, "### all ", "### "), memberContents)
}

// TestAlzlibMemberReadmeMdWithOptionsWithoutAssets documents a member that declares no policy or
// role assets, like the lib folder of the accelerator, so that its contents are not left empty.
func TestAlzlibMemberReadmeMdWithOptionsWithoutAssets(t *testing.T) {
	ctx := context.Background()
	lib := alzlib.NewCustomLibraryReference(cmdTestdata + "/standalone")

	var buf bytes.Buffer

	require.NoError(t, AlzlibMemberReadmeMdWithOptions(ctx, &buf, nil, lib))
	assert.Contains(t, buf.String(), "This library member does not declare any policy definitions")
}

// TestAlzlibMemberReadmeMdWithOptionsRedefinedAssets documents a member that redefines assets of
// its dependency. They have the same names in both libraries, and must still be listed.
func TestAlzlibMemberReadmeMdWithOptionsRedefinedAssets(t *testing.T) {
	ctx := context.Background()
	opts := alzlib.NewAlzLib(nil).Options
	opts.AllowOverwrite = true
	libs := []alzlib.LibraryReference{
		alzlib.NewCustomLibraryReference(cmdTestdata + "/libraryoverwrite/dependency"),
		alzlib.NewCustomLibraryReference(cmdTestdata + "/libraryoverwrite/member"),
	}

	var buf bytes.Buffer

	require.NoError(t, AlzlibMemberReadmeMdWithOptions(ctx, &buf, opts, libs...))

	readme := buf.String()
	assert.Contains(t, readme, "### architecture `shared`")
	assert.Contains(t, readme, "### default name `shared`")

	_, contents, found := strings.Cut(readme, "## Contents")
	require.True(t, found)
	assert.Contains(t, contents, "- shared-pa")
	assert.Contains(t, contents, "- member-only-pa")
	assert.Contains(t, contents, "- member-pd")
	// The member archetype references dependency-pd, but only the dependency declares it.
	assert.NotContains(t, contents, "dependency-pd")
}
