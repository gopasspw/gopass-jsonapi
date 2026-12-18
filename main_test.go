package main

import (
	"context"
	"testing"

	"github.com/gopasspw/gopass/pkg/gopass"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAgeAgentCommandTree(t *testing.T) {
	t.Parallel()

	app := buildApp(newCLI(), []string{name})

	ageCmd := app.Command("age")
	require.NotNil(t, ageCmd)
	require.True(t, ageCmd.Hidden)

	agentCmd := ageCmd.Command("agent")
	require.NotNil(t, agentCmd)
	require.True(t, agentCmd.Hidden)

	startCmd := agentCmd.Command("start")
	require.NotNil(t, startCmd)
	require.True(t, startCmd.Hidden)
}

func TestAgeAgentStartDispatch(t *testing.T) {
	t.Parallel()

	served := false
	ja := newCLI()
	ja.newStore = func(context.Context) (gopass.Store, error) {
		t.Fatal("age agent start must not open the store")

		return nil, assert.AnError
	}
	ja.serveAgent = func(context.Context) error {
		served = true

		return nil
	}

	args := []string{name, "age", "agent", "start"}
	app := buildApp(ja, args)
	require.NoError(t, app.Run(t.Context(), args))
	assert.True(t, served, "age agent start must dispatch to Serve")
}
