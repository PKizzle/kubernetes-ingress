package service

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/haproxytech/kubernetes-ingress/pkg/annotations"
	"github.com/haproxytech/kubernetes-ingress/pkg/haproxy/instance"
	"github.com/haproxytech/kubernetes-ingress/pkg/store"
	"github.com/haproxytech/kubernetes-ingress/pkg/utils"
)

// The running process learns about a new or changed backend section only from a reload.
func TestHandleBackendRequestsReload(t *testing.T) {
	client, _ := ownershipClient(t)
	k := store.NewK8sStore(utils.OSArgs{})
	k.GetNamespace("ns")
	s := ownershipService("", "")
	handle := func(timeout string) bool {
		instance.Reset()
		s.annotations = []map[string]string{{"timeout-server": timeout}}
		require.NoError(t, s.HandleBackend(k, client, annotations.New()))
		return instance.NeedReload()
	}

	require.True(t, handle("10s"), "a new backend")
	require.False(t, handle("10s"), "an unchanged backend")
	require.True(t, handle("20s"), "a changed backend option")
}
