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
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/haproxytech/kubernetes-ingress/pkg/haproxy/api"
	"github.com/haproxytech/kubernetes-ingress/pkg/store"
	"github.com/haproxytech/kubernetes-ingress/pkg/utils"
)

// frontendSnippetStub implements only what UpdateFrontendCfgSnippet calls.
type frontendSnippetStub struct {
	api.HAProxyClient
	set   map[string][]string
	calls int
}

func (s *frontendSnippetStub) FrontendCfgSnippetSet(frontendName string, value []string) error {
	if s.set == nil {
		s.set = map[string][]string{}
	}
	s.set[frontendName] = value
	s.calls++
	return nil
}

func syncFrontendSnippet(t *testing.T, stub *frontendSnippetStub, configMap map[string]string) []string {
	t.Helper()
	snippet := NewCfgSnippet(ConfigSnippetOptions{Name: "frontend-config-snippet", Frontend: utils.Ptr("https")})
	require.NoError(t, snippet.Process(store.K8s{}, configMap))
	updated, err := UpdateFrontendCfgSnippet(stub, "http", "https", "stats")
	require.NoError(t, err)
	return updated
}

// What UpdateFrontendCfgSnippet returns decides whether HAProxy is reloaded. A frontend
// snippet set in the ConfigMap, with no custom annotation next to it, has to be reported
// when it appears, when it changes and when it is removed; otherwise the configuration
// file is rewritten while the running workers keep the previous frontend.
func TestFrontendConfigSnippetChangeIsReported(t *testing.T) {
	InitCfgSnippet()
	t.Cleanup(InitCfgSnippet)
	stub := &frontendSnippetStub{}

	configMap := map[string]string{"frontend-config-snippet": "option dontlognull\nhttp-request del-header Forwarded\n"}
	require.NotEmpty(t, syncFrontendSnippet(t, stub, configMap), "a new snippet must be reported")
	require.Equal(t, []string{"option dontlognull", "http-request del-header Forwarded"}, stub.set["https"])

	require.Empty(t, syncFrontendSnippet(t, stub, configMap), "an unchanged snippet must not be reported")
	require.Equal(t, []string{"option dontlognull", "http-request del-header Forwarded"}, stub.set["https"])

	configMap["frontend-config-snippet"] = "option dontlognull\n"
	require.NotEmpty(t, syncFrontendSnippet(t, stub, configMap), "a changed snippet must be reported")
	require.Equal(t, []string{"option dontlognull"}, stub.set["https"])

	delete(configMap, "frontend-config-snippet")
	require.NotEmpty(t, syncFrontendSnippet(t, stub, configMap), "a removed snippet must be reported")
	require.Empty(t, stub.set["https"], "a removed snippet must leave the frontend")

	calls := stub.calls
	require.Empty(t, syncFrontendSnippet(t, stub, configMap))
	require.Equal(t, calls, stub.calls, "a frontend without snippet lines is left alone")
}

// The lines of the custom annotations are rendered before the snippet without becoming
// part of it: the snippet kept for the next comparison is the ConfigMap value alone.
func TestFrontendConfigSnippetKeepsItsOwnLines(t *testing.T) {
	InitCfgSnippet()
	t.Cleanup(InitCfgSnippet)
	stub := &frontendSnippetStub{}

	configMap := map[string]string{"frontend-config-snippet": "option dontlognull\n"}
	syncFrontendSnippet(t, stub, configMap)

	cfgSnippet.frontendsCustom["https"]["example.com/timeout"] = &cfgData{
		status:  store.ADDED,
		value:   []string{"### example.com/timeout ###", "timeout client 30s"},
		updated: []string{"timeout client 30s"},
	}
	updated, err := UpdateFrontendCfgSnippet(stub, "https")
	require.NoError(t, err)
	require.Equal(t, []string{"timeout client 30s"}, updated)
	require.Equal(t, []string{
		"### example.com/timeout ###", "timeout client 30s",
		"### custom annotations end ###",
		"option dontlognull",
	}, stub.set["https"])
	require.Equal(t, []string{"option dontlognull"}, cfgSnippet.frontends["https"].value)
}
