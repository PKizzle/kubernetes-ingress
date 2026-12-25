package annotations

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/haproxytech/kubernetes-ingress/pkg/annotations/validators"
	"github.com/haproxytech/kubernetes-ingress/pkg/store"
	"github.com/haproxytech/kubernetes-ingress/pkg/utils"
)

// setRules loads validation rules under the example.com prefix for one test.
func setRules(t *testing.T, rules map[string]validators.Rule) {
	t.Helper()
	validator, err := validators.Get()
	require.NoError(t, err)
	require.NoError(t, validator.Set("example.com", validators.Config{ValidationRules: rules}))
	t.Cleanup(validator.Clear)
}

// A rule added at run time takes the place it has after a restart.
func TestCustomAnnotationsKeepTheirOrderWhenOneIsAdded(t *testing.T) {
	setRules(t, map[string]validators.Rule{
		"z-first":  {Type: "string", Rule: "true", OrderPriority: 3, Section: "all"},
		"m-second": {Type: "string", Rule: "true", OrderPriority: 2, Section: "all"},
		"a-third":  {Type: "string", Rule: "true", OrderPriority: 1, Section: "all"},
	})
	want := []string{"example.com/z-first", "example.com/m-second", "example.com/a-third"}

	for _, tc := range []struct {
		section string
		opts    ConfigSnippetOptions
		data    func() map[string]*cfgData
	}{
		{"backend", ConfigSnippetOptions{Backend: utils.Ptr("be")}, func() map[string]*cfgData { return cfgSnippet.backends["be"] }},
		{"frontend", ConfigSnippetOptions{Frontend: utils.Ptr("http")}, func() map[string]*cfgData { return cfgSnippet.frontendsCustom["http"] }},
	} {
		t.Run(tc.section, func(t *testing.T) {
			InitCfgSnippet()
			t.Cleanup(InitCfgSnippet)
			prefix := tc.section + ".example.com/"
			anns := map[string]string{prefix + "z-first": "a", prefix + "a-third": "c"}
			require.NoError(t, NewCfgSnippet(tc.opts).Process(store.K8s{}, anns))

			anns[prefix+"m-second"] = "b"
			require.NoError(t, NewCfgSnippet(tc.opts).Process(store.K8s{}, anns))

			require.Equal(t, want, sortedOrigins(tc.data()))
		})
	}
}

// Swapping the priorities of two rules changes no text, and still has to reach HAProxy.
func TestCustomAnnotationsReportAnOrderChange(t *testing.T) {
	InitCfgSnippet()
	t.Cleanup(InitCfgSnippet)
	process := func(first, second int) {
		setRules(t, map[string]validators.Rule{
			"one": {Type: "string", Rule: "true", OrderPriority: first, Section: "backend"},
			"two": {Type: "string", Rule: "true", OrderPriority: second, Section: "backend"},
		})
		anns := map[string]string{"backend.example.com/one": "a", "backend.example.com/two": "b"}
		require.NoError(t, NewCfgSnippet(ConfigSnippetOptions{Backend: utils.Ptr("be")}).Process(store.K8s{}, anns))
	}
	process(2, 1)
	require.NoError(t, updateConfigSnippet(&snippetSetterStub{}, nil))
	cfgSnippet.reloadPending = false

	process(1, 2)
	require.NoError(t, updateConfigSnippet(&snippetSetterStub{}, nil))

	require.True(t, ReloadPending())
}
