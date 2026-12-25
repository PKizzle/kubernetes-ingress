package service

import (
	"testing"

	"github.com/haproxytech/client-native/v6/models"
	"github.com/stretchr/testify/require"

	v3 "github.com/haproxytech/kubernetes-ingress/crs/api/ingress/v3"
	"github.com/haproxytech/kubernetes-ingress/pkg/annotations"
	"github.com/haproxytech/kubernetes-ingress/pkg/haproxy/instance"
	"github.com/haproxytech/kubernetes-ingress/pkg/store"
	"github.com/haproxytech/kubernetes-ingress/pkg/utils"
)

// The block goes with the annotation that caused it, and HAProxy is reloaded both times.
func TestRejectedCustomAnnotationBlocksTheBackendUntilFixed(t *testing.T) {
	annotations.DenyRejectedCustomAnnotations(true, true)
	t.Cleanup(func() { annotations.DenyRejectedCustomAnnotations(false, false) })
	for _, tcp := range []bool{false, true} {
		client, _ := ownershipClient(t)
		k := store.NewK8sStore(utils.OSArgs{})
		k.GetNamespace("ns")
		s := ownershipService("", "")
		s.modeTCP = tcp
		handle := func(anns map[string]string) (http models.HTTPRequestRules, tcp models.TCPRequestRules, reload bool) {
			instance.Reset()
			annotations.ResetCustomAnnotationRejections()
			s.resource.Annotations = anns
			s.annotations = []map[string]string{anns}
			require.NoError(t, s.HandleBackend(k, client, annotations.New()))
			http, err := client.HTTPRequestRulesGet("backend", "ns_svc_svc_http")
			require.NoError(t, err)
			tcp, err = client.TCPRequestRulesGet("backend", "ns_svc_svc_http")
			require.NoError(t, err)
			return http, tcp, instance.NeedReload()
		}
		handle(nil)

		httpRules, tcpRules, reload := handle(map[string]string{"backend.example.com/gate": "a"})
		require.True(t, reload)
		if tcp {
			require.Empty(t, httpRules)
			require.Len(t, tcpRules, 1)
			require.Equal(t, "reject", tcpRules[0].Action)
		} else {
			require.Empty(t, tcpRules)
			require.Len(t, httpRules, 1)
			require.Equal(t, "deny", httpRules[0].Type)
			require.Equal(t, int64(503), *httpRules[0].DenyStatus)
		}
		_, _, reload = handle(map[string]string{"backend.example.com/gate": "a"})
		require.False(t, reload)

		httpRules, tcpRules, reload = handle(nil)
		require.True(t, reload)
		require.Empty(t, httpRules)
		require.Empty(t, tcpRules)
	}
}

// A Backend custom resource can bring rules that end the evaluation.
func TestDenyComesBeforeTheOtherRules(t *testing.T) {
	backend := &v3.BackendSpec{}
	backend.Mode = "http"
	backend.HTTPRequestRuleList = models.HTTPRequestRules{{Type: "allow"}}
	denyBackend(backend)
	require.Equal(t, "deny", backend.HTTPRequestRuleList[0].Type)
	require.Equal(t, "allow", backend.HTTPRequestRuleList[1].Type)
}
