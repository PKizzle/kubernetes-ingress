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
	"bytes"
	"log"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/haproxytech/kubernetes-ingress/pkg/haproxy/api"
	"github.com/haproxytech/kubernetes-ingress/pkg/store"
)

// snippetSetterStub implements only what updateConfigSnippet calls. The embedded
// interface supplies the rest of the method set and panics if anything else is
// reached, which keeps the stub honest about what the code under test touches.
type snippetSetterStub struct {
	api.HAProxyClient
	set map[string][]string
}

func (s *snippetSetterStub) BackendCfgSnippetSet(backendName string, value []string) error {
	if s.set == nil {
		s.set = map[string][]string{}
	}
	s.set[backendName] = value
	return nil
}

// capturedLogs redirects the logger, which writes through the standard log package,
// and returns what it produced during fn.
func capturedLogs(t *testing.T, fn func()) string {
	t.Helper()
	var buf bytes.Buffer
	log.SetOutput(&buf)
	defer log.SetOutput(os.Stderr)
	fn()
	return buf.String()
}

// A snippet HAProxy refused to parse is dropped so the rest of the configuration can
// load, and the backend then runs without it while the generated configuration looks
// complete. The parse error is reported only on the sync that first rejected it, so the
// condition has to be restated afterwards or it becomes invisible.
func TestDisabledConfigSnippetWarnsOnEverySync(t *testing.T) {
	for _, tc := range []struct {
		name     string
		origin   string
		wantKind string
		wantName string
	}{
		{"service origin", SERVICE_NAME_PREFIX + "network/video", "service", "network/video"},
		{"ingress origin", INGRESS_NAME_PREFIX + "network/photo", "ingress", "network/photo"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			InitCfgSnippet()
			t.Cleanup(InitCfgSnippet)
			const backend = "network_svc_video_http"
			cfgSnippet.backends[backend] = map[string]*cfgData{
				tc.origin: {status: store.EMPTY, disabled: true, value: []string{"option forwarded"}},
			}

			stub := &snippetSetterStub{}
			var err error
			out := capturedLogs(t, func() { err = updateConfigSnippet(stub, nil) })
			require.NoError(t, err)

			require.Contains(t, out, "is disabled because HAProxy refused to parse it",
				"a disabled snippet must be reported on every sync, not only when it is first disabled")
			require.Contains(t, out, tc.wantKind+" '"+tc.wantName+"'",
				"the warning must name the resource that can be edited")
			require.Contains(t, out, backend, "the warning must name the affected backend")
			require.NotContains(t, out, tc.origin,
				"the warning must not leak the internal origin key")

			// The snippet really is withheld from the backend: that is what makes the
			// warning the only signal that anything is missing.
			require.NotContains(t, strings.Join(stub.set[backend], "\n"), "option forwarded")
		})
	}
}

// The escape hints have to survive Go's own string escaping, or the advice is wrong.
func TestDisabledConfigSnippetMessageRendersEscapes(t *testing.T) {
	msg := cfgSnippetDisabled
	require.Contains(t, msg, `'\$'`)
	require.Contains(t, msg, `'\\'`)
}

func TestDescribeSnippetOrigin(t *testing.T) {
	for _, tc := range []struct{ origin, kind, name string }{
		{SERVICE_NAME_PREFIX + "ns/svc", "service", "ns/svc"},
		{INGRESS_NAME_PREFIX + "ns/ing", "ingress", "ns/ing"},
		{"configmap", "configmap", "configmap"},
		{"something-else", "origin", "something-else"},
	} {
		kind, name := describeSnippetOrigin(tc.origin)
		require.Equal(t, tc.kind, kind, tc.origin)
		require.Equal(t, tc.name, name, tc.origin)
	}
}
