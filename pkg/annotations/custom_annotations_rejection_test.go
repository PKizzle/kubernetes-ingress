package annotations

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/haproxytech/kubernetes-ingress/pkg/annotations/validators"
	"github.com/haproxytech/kubernetes-ingress/pkg/metrics"
	"github.com/haproxytech/kubernetes-ingress/pkg/store"
	"github.com/haproxytech/kubernetes-ingress/pkg/utils"
)

const gate = "backend.example.com/gate"

// rejectionStore holds the Services app (ports http and admin) and api, and an empty ConfigMap.
func rejectionStore() store.K8s {
	k := store.NewK8sStore(utils.OSArgs{ConfigMap: utils.NamespaceValue{Namespace: "infra", Name: "main"}})
	services := k.GetNamespace("ns").Services
	services["app"] = &store.Service{Namespace: "ns", Name: "app", Ports: []store.ServicePort{{Name: "http", Port: 80}, {Name: "admin", Port: 81}}}
	services["api"] = &store.Service{Namespace: "ns", Name: "api", Ports: []store.ServicePort{{Port: 80}}}
	return k
}

func rejectionIngress(name string, annotations map[string]string, services ...string) *store.Ingress {
	paths := map[string]*store.IngressPath{}
	for _, service := range services {
		paths[service] = &store.IngressPath{SvcNamespace: "ns", SvcName: service}
	}
	return &store.Ingress{IngressCore: store.IngressCore{
		Namespace: "ns", Name: name, Annotations: annotations,
		Rules: map[string]*store.IngressRule{"": {Paths: paths}},
	}}
}

func setupRejection(t *testing.T, enabled bool) {
	t.Helper()
	InitCfgSnippet()
	DenyRejectedCustomAnnotations(enabled, true)
	t.Cleanup(func() {
		InitCfgSnippet()
		DenyRejectedCustomAnnotations(false, false)
	})
}

// processApp renders port http of the Service app and tells whether it is blocked.
func processApp(t *testing.T, k store.K8s, ingress *store.Ingress, sharedWith ...*store.Ingress) bool {
	t.Helper()
	service, err := k.GetService("ns", "app")
	require.NoError(t, err)
	snippet := NewCfgSnippet(ConfigSnippetOptions{Name: "backend-config-snippet", Backend: utils.Ptr("ns_svc_app_http"), Ingress: ingress})
	snippet.SetService(service)
	snippet.SetSharedWith(sharedWith)
	sources := []map[string]string{service.Annotations}
	if ingress != nil {
		sources = append(sources, ingress.Annotations)
	}
	require.NoError(t, snippet.Process(k, append(sources, k.ConfigMaps.Main.Annotations)...))
	return snippet.Denied()
}

func TestRejectedCustomAnnotationBlocksItsBackend(t *testing.T) {
	const ok = "http-request deny"
	for _, tc := range []struct {
		name       string
		annotation string
		value      string
		rule       validators.Rule
		reason     string
	}{
		{"applied", gate, "a", validators.Rule{Template: ok}, ""},
		{"renders nothing on purpose", gate, "off", validators.Rule{Template: `{{if ne .value "off"}}x{{end}}`}, ""},
		{"not a custom annotation", "backend-config-snippet", "# a", validators.Rule{}, ""},
		{"unknown rule", "backend.example.com/gaet", "a", validators.Rule{Template: ok}, "unknown_rule"},
		{"unknown prefix", "backend.exmaple.com/gate", "a", validators.Rule{Template: ok}, "unknown_prefix"},
		{"frontend annotation", "frontend.example.com/gate", "a", validators.Rule{Template: ok}, "wrong_section"},
		{"rule for frontends", gate, "a", validators.Rule{Template: ok, Section: "frontend"}, "wrong_section"},
		{"other namespace", gate, "a", validators.Rule{Template: ok, Namespaces: []string{"other"}}, "out_of_scope"},
		{"other ingress", gate, "a", validators.Rule{Template: ok, Ingresses: []string{"other"}}, "out_of_scope"},
		{"other service", gate, "a", validators.Rule{Template: ok, Resources: []string{"other"}}, "out_of_scope"},
		{"invalid value", gate, "a", validators.Rule{Template: ok, Rule: "value == 'b'"}, "invalid_value"},
		{"empty value", gate, "", validators.Rule{Template: ok}, "empty_value"},
		{"broken template", gate, "a", validators.Rule{Template: "{{.value"}, "render_failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setupRejection(t, true)
			if tc.rule.Rule == "" {
				tc.rule.Rule = "true"
			}
			tc.rule.Type = "string"
			setRules(t, map[string]validators.Rule{"gate": tc.rule})

			denied := processApp(t, rejectionStore(), rejectionIngress("ing", map[string]string{tc.annotation: tc.value}, "app"))

			require.Equal(t, tc.reason != "", denied)
			var want []metrics.RejectedCustomAnnotation
			if tc.reason != "" {
				want = []metrics.RejectedCustomAnnotation{{Kind: "Ingress", Namespace: "ns", Name: "ing", Annotation: tc.annotation, Reason: tc.reason}}
			}
			require.Equal(t, want, RejectedCustomAnnotations())
		})
	}
}

func TestRejectionIsOptIn(t *testing.T) {
	setupRejection(t, false)
	setRules(t, nil)
	require.False(t, processApp(t, rejectionStore(), rejectionIngress("ing", map[string]string{gate: "a"}, "app")))
	require.Empty(t, RejectedCustomAnnotations())
}

func TestMissingRulesBlock(t *testing.T) {
	setupRejection(t, true)
	validator, err := validators.Get()
	require.NoError(t, err)
	validator.Clear()

	require.True(t, processApp(t, rejectionStore(), rejectionIngress("ing", map[string]string{gate: "a"}, "app")))
	require.Equal(t, "rules_not_loaded", RejectedCustomAnnotations()[0].Reason)
}

// A rule edited into one that does not compile keeps its previous program until a restart.
func TestRuleThatNoLongerCompilesBlocks(t *testing.T) {
	setupRejection(t, true)
	setRules(t, map[string]validators.Rule{"gate": {Type: "string", Rule: "true"}})
	validator, err := validators.Get()
	require.NoError(t, err)
	require.Error(t, validator.Set("example.com", validators.Config{ValidationRules: map[string]validators.Rule{"gate": {Type: "string", Rule: "value =="}}}))

	require.True(t, processApp(t, rejectionStore(), rejectionIngress("ing", map[string]string{gate: "a"}, "app")))
	require.Equal(t, "invalid_rule", RejectedCustomAnnotations()[0].Reason)
}

// A limited rule leaves the other backends of the same resource out on purpose.
func TestLimitedRuleDoesNotBlockTheOtherBackends(t *testing.T) {
	for _, tc := range []struct {
		name     string
		resource string
		source   func(k store.K8s) *store.Ingress
		denied   bool
	}{
		{"service of the same ingress", "api", func(store.K8s) *store.Ingress {
			return rejectionIngress("ing", map[string]string{gate: "a"}, "app", "api")
		}, false},
		{"backend of the same ingress", "ns_svc_api_80", func(store.K8s) *store.Ingress {
			return rejectionIngress("ing", map[string]string{gate: "a"}, "app", "api")
		}, false},
		{"service of no path", "api", func(store.K8s) *store.Ingress {
			return rejectionIngress("ing", map[string]string{gate: "a"}, "app")
		}, true},
		{"other port of the service", "ns_svc_app_admin", func(k store.K8s) *store.Ingress {
			k.Namespaces["ns"].Services["app"].Annotations = map[string]string{gate: "a"}
			return nil
		}, false},
		{"unknown port of the service", "ns_svc_app_amdin", func(k store.K8s) *store.Ingress {
			k.Namespaces["ns"].Services["app"].Annotations = map[string]string{gate: "a"}
			return nil
		}, true},
		{"any service from the ConfigMap", "other", func(k store.K8s) *store.Ingress {
			k.ConfigMaps.Main.Annotations = map[string]string{gate: "a"}
			return nil
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setupRejection(t, true)
			setRules(t, map[string]validators.Rule{"gate": {Type: "string", Rule: "true", Resources: []string{tc.resource}}})
			k := rejectionStore()
			require.Equal(t, tc.denied, processApp(t, k, tc.source(k)))
		})
	}
}

// The backend is built from the first Ingress, the annotations of the others are not in it.
func TestAnnotationOfAnIngressSharingTheBackendBlocks(t *testing.T) {
	for _, tc := range []struct {
		name   string
		own    map[string]string
		denied bool
	}{
		{"missing on the first", nil, true},
		{"another value on the first", map[string]string{gate: "b"}, true},
		{"same on the first", map[string]string{gate: "a"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setupRejection(t, true)
			setRules(t, map[string]validators.Rule{"gate": {Type: "string", Rule: "true"}})
			other := rejectionIngress("other", map[string]string{gate: "a"}, "app")

			require.Equal(t, tc.denied, processApp(t, rejectionStore(), rejectionIngress("ing", tc.own, "app"), other))

			if tc.denied {
				require.Equal(t, []metrics.RejectedCustomAnnotation{
					{Kind: "Ingress", Namespace: "ns", Name: "other", Annotation: gate, Reason: "shared_backend"},
				}, RejectedCustomAnnotations())
			}
		})
	}
}

func TestIngressAnnotationsThatAreNotAllowedBlock(t *testing.T) {
	setupRejection(t, true)
	DenyRejectedCustomAnnotations(true, false)
	setRules(t, map[string]validators.Rule{"gate": {Type: "string", Rule: "true"}})

	require.True(t, processApp(t, rejectionStore(), rejectionIngress("ing", map[string]string{gate: "a"}, "app")))
	require.Equal(t, "ingress_annotations_disabled", RejectedCustomAnnotations()[0].Reason)
	require.Empty(t, cfgSnippet.backends["ns_svc_app_http"], "the annotation must not be applied either")
}

func TestRejectionIsLoggedOnceAndClearedWhenFixed(t *testing.T) {
	setupRejection(t, true)
	setRules(t, map[string]validators.Rule{"gate": {Type: "string", Rule: "value == 'a'"}})
	k := rejectionStore()
	sync := func(value string) (denied bool, logs string) {
		ResetCustomAnnotationRejections()
		logs = capturedLogs(t, func() {
			denied = processApp(t, k, rejectionIngress("ing", map[string]string{gate: value}, "app"))
			RejectedCustomAnnotations()
		})
		return denied, logs
	}

	denied, logs := sync("b")
	require.True(t, denied)
	require.Contains(t, logs, "Ingress 'ns/ing': custom annotation '"+gate+"' cannot be applied (invalid_value)")
	denied, logs = sync("b")
	require.True(t, denied)
	require.Empty(t, logs)
	denied, _ = sync("a")
	require.False(t, denied)
	require.Empty(t, RejectedCustomAnnotations())
	_, logs = sync("b")
	require.NotEmpty(t, logs)
}

// A broken frontend annotation is reported, and blocks nothing.
func TestRejectedFrontendAnnotationIsReported(t *testing.T) {
	setupRejection(t, true)
	setRules(t, map[string]validators.Rule{
		"limited": {Type: "string", Rule: "true", Section: "frontend", Resources: []string{"https"}},
	})
	k := rejectionStore()
	k.ConfigMaps.Main.Annotations = map[string]string{"frontend.example.com/limited": "a", "frontend.example.com/typo": "a"}

	require.NoError(t, NewCfgSnippet(ConfigSnippetOptions{Name: "frontend-config-snippet", Frontend: utils.Ptr("http")}).Process(k, k.ConfigMaps.Main.Annotations))

	require.Equal(t, []metrics.RejectedCustomAnnotation{
		{Kind: "ConfigMap", Namespace: "infra", Name: "main", Annotation: "frontend.example.com/typo", Reason: "unknown_rule"},
	}, RejectedCustomAnnotations())
}
