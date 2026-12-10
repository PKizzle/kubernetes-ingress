package rules

import (
	"testing"

	"github.com/haproxytech/client-native/v6/configuration"
	"github.com/haproxytech/client-native/v6/configuration/options"
	"github.com/haproxytech/client-native/v6/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/haproxytech/kubernetes-ingress/pkg/haproxy/instance"
)

type trackTestClient struct {
	orderingTestClient
	backends map[string]models.BackendBase
}

func (c *trackTestClient) BackendCreateOrUpdate(backend models.BackendBase) (map[string][]interface{}, bool) {
	if c.backends == nil {
		c.backends = map[string]models.BackendBase{}
	}
	old, ok := c.backends[backend.Name]
	c.backends[backend.Name] = backend
	if !ok {
		return nil, true
	}
	return old.Diff(backend), false
}

type trackDecl struct {
	frontend string
	size     int64
	ingress  bool
}

// reconcile declares the track rules the way one controller sync does and reports
// whether it asked for a reload.
func reconcile(t *testing.T, rs *SectionRules, client *trackTestClient, decls ...trackDecl) bool {
	t.Helper()
	rs.CleanRules()
	for _, d := range decls {
		size := d.size
		rule := &ReqTrack{TableName: "RateLimit-1000", TablePeriod: &[]int64{1000}[0], TableSize: &size, TrackKey: "src"}
		require.NoError(t, rs.AddRule(d.frontend, rule, d.ingress))
	}
	instance.Reset()
	rs.RefreshRules(client)
	return instance.NeedReload()
}

// An "ip" table holds IPv4 keys only, so IPv6 clients would never be tracked.
func TestReqTrackTableHoldsBothFamilies(t *testing.T) {
	client := &trackTestClient{}
	reconcile(t, New(), client, trackDecl{frontend: "http", size: 1000})
	table := client.backends["RateLimit-1000"]
	require.NotNil(t, table.StickTable)
	assert.Equal(t, "ipv6", table.StickTable.Type)
	assert.Equal(t, "localinstance", table.StickTable.Peers)
	assert.Equal(t, "http_req_rate(1000)", table.StickTable.Store)
	rule := client.frontendRules["http"][0]
	assert.Equal(t, "src", rule.TrackScKey)
	assert.Equal(t, "RateLimit-1000", rule.TrackScTable)
}

func TestReqTrackTableSizeIsLargestDeclaration(t *testing.T) {
	small := trackDecl{frontend: "http", size: 1024, ingress: true}
	large := trackDecl{frontend: "https", size: 102400}
	for name, decls := range map[string][]trackDecl{
		"small first": {small, large},
		"large first": {large, small},
	} {
		t.Run(name, func(t *testing.T) {
			client := &trackTestClient{}
			assert.True(t, reconcile(t, New(), client, decls...))
			assert.Equal(t, int64(102400), *client.backends["RateLimit-1000"].StickTable.Size)
		})
	}
}

func TestReqTrackTableSizeShrinksWithItsDeclarations(t *testing.T) {
	rs := New()
	client := &trackTestClient{}
	reconcile(t, rs, client, trackDecl{frontend: "http", size: 1024}, trackDecl{frontend: "http", size: 4096, ingress: true})
	assert.Equal(t, int64(4096), *client.backends["RateLimit-1000"].StickTable.Size)

	assert.False(t, reconcile(t, rs, client, trackDecl{frontend: "http", size: 1024}, trackDecl{frontend: "http", size: 4096, ingress: true}),
		"an unchanged table must not reload")

	assert.True(t, reconcile(t, rs, client, trackDecl{frontend: "http", size: 1024}), "a resized table must reload")
	assert.Equal(t, int64(1024), *client.backends["RateLimit-1000"].StickTable.Size)
}

func TestReqTrackMaskedKeyRendersInConfiguration(t *testing.T) {
	client := &trackTestClient{}
	frontend := &models.Frontend{FrontendBase: models.FrontendBase{Name: "http", Mode: "http"}}
	require.NoError(t, ReqTrack{TableName: "RateLimit-1000", TrackKey: "src,ipmask(32,64)"}.Create(client, frontend, ""))
	action, err := configuration.SerializeHTTPRequestRule(client.frontendRules["http"][0], &options.ConfigurationOptions{})
	require.NoError(t, err)
	assert.Equal(t, "track-sc0 src,ipmask(32,64) table RateLimit-1000", action.String())
}
