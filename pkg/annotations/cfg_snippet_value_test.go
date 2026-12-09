// Copyright 2019 HAProxy Technologies LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//    http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package annotations

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/haproxytech/kubernetes-ingress/pkg/annotations/common"
	"github.com/haproxytech/kubernetes-ingress/pkg/store"
	"github.com/haproxytech/kubernetes-ingress/pkg/utils"
)

// A frontend snippet as a ConfigMap carries it: several directives, with comments
// between them and commented-out directives after them.
const frontendSnippetWithComments = `option dontlognull
option dontlog-normal
# This controller is the first hop, so client-supplied forwarding headers are spoofed:
# ` + "`option forwardfor`" + ` appends, and authentik trusts XFF[0], which the LAN policies test.
http-request del-header X-Forwarded-For
http-request del-header X-Real-IP
http-request del-header Forwarded
# option httplog
# option httpslog
# log-format "${HAPROXY_HTTP_LOG_FMT}\n%{+Q}[var(txn.req_hdrs)]"
# http-request set-var(txn.req_hdrs) req.hdrs
`

// A global snippet that ends the global section with a section of its own, whose
// directives are indented.
const globalSnippetWithSection = `tune.quic.fe.max-idle-timeout 3600000
cache oidc-micro
    total-max-size 4
    max-object-size 32768
    max-age 300
    process-vary on
`

func snippetLines(value string) []string {
	return strings.Split(strings.Trim(value, "\n"), "\n")
}

// A config snippet is raw HAProxy configuration. It must reach the configuration line
// for line, comments included: a snippet dropped for holding a '#' or a line break
// leaves HAProxy running without the rules it carries, with no configuration error.
func TestConfigSnippetIsReadVerbatim(t *testing.T) {
	for _, tc := range []struct {
		name     string
		opts     ConfigSnippetOptions
		value    string
		rendered func() []string
	}{
		{
			name:     "frontend snippet with comments",
			opts:     ConfigSnippetOptions{Name: "frontend-config-snippet", Frontend: utils.Ptr("https")},
			value:    frontendSnippetWithComments,
			rendered: func() []string { return cfgSnippet.frontends["https"].value },
		},
		{
			name:     "stats snippet with comments",
			opts:     ConfigSnippetOptions{Name: "stats-config-snippet", Frontend: utils.Ptr("stats")},
			value:    "stats auth admin:admin # default credentials\nstats refresh 5s\n",
			rendered: func() []string { return cfgSnippet.frontends["stats"].value },
		},
		{
			name:     "global snippet with a section",
			opts:     ConfigSnippetOptions{Name: "global-config-snippet"},
			value:    globalSnippetWithSection,
			rendered: func() []string { return cfgSnippet.global.value },
		},
		{
			name:  "backend snippet of the ConfigMap with comments",
			opts:  ConfigSnippetOptions{Name: "backend-config-snippet", Backend: utils.Ptr("configmap")},
			value: "# applies to every backend\nhttp-response del-header Server\n",
			rendered: func() []string {
				// The first line is the origin comment the controller adds.
				return cfgSnippet.backends["configmap"]["configmap"].value[1:]
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			InitCfgSnippet()
			t.Cleanup(InitCfgSnippet)

			k := store.K8s{ConfigMaps: store.ConfigMaps{Main: &store.ConfigMap{Namespace: "network", Name: "controller"}}}
			configMap := map[string]string{tc.opts.Name: tc.value}
			require.NoError(t, NewCfgSnippet(tc.opts).Process(k, configMap))

			require.Equal(t, snippetLines(tc.value), tc.rendered())
		})
	}
}

// The exemption is for config snippets only: the same value under any other name is
// still discarded by the lookup every other annotation goes through.
func TestConfigSnippetValueIsRefusedElsewhere(t *testing.T) {
	for _, value := range []string{frontendSnippetWithComments, globalSnippetWithSection} {
		annotations := map[string]string{"set-host": value}
		require.Equal(t, value, snippetValue("set-host", annotations))
		require.Empty(t, common.GetValue("set-host", annotations))
	}
}

// A backend snippet on an Ingress, shaped like an auth gate: comment lines, an empty
// comment, quoted strings and a JSON path, across several lines.
const ingressBackendSnippetWithComments = `option forwardfor if-none
# Never let a client assert a reverse-proxy identity.
http-request del-header X-WEBAUTH-USER
#
acl ak_session req.cook(authentik_session),jwt_payload_query('$.authenticated') -m bool
http-request return status 200 content-type "text/html" string "<!doctype html><title>Signed out</title>" if METH_GET { path /autologout }
`

func TestIngressBackendConfigSnippetIsReadVerbatim(t *testing.T) {
	InitCfgSnippet()
	t.Cleanup(InitCfgSnippet)

	ingress := &store.Ingress{IngressCore: store.IngressCore{Namespace: "gitea", Name: "gitea"}}
	opts := ConfigSnippetOptions{Name: "backend-config-snippet", Backend: utils.Ptr("gitea_svc_http"), Ingress: ingress}
	ingressAnnotations := map[string]string{opts.Name: ingressBackendSnippetWithComments}
	// Service, Ingress and ConfigMap annotations, in the order the controller passes them.
	require.NoError(t, NewCfgSnippet(opts).Process(store.K8s{}, map[string]string{}, ingressAnnotations, map[string]string{}))

	rendered := cfgSnippet.backends["gitea_svc_http"][INGRESS_NAME_PREFIX+"gitea/gitea"].value
	// The first line is the origin comment the controller adds.
	require.Equal(t, snippetLines(ingressBackendSnippetWithComments), rendered[1:])
}
