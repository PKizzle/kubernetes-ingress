package rules

import (
	"testing"

	"github.com/haproxytech/client-native/v6/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/haproxytech/kubernetes-ingress/pkg/haproxy/api"
)

type trackTestClient struct {
	api.HAProxyClient
	backend  models.BackendBase
	httpRule models.HTTPRequestRule
}

func (c *trackTestClient) BackendUsed(string) bool { return false }

func (c *trackTestClient) BackendCreateOrUpdate(backend models.BackendBase) (map[string][]interface{}, bool) {
	c.backend = backend
	return nil, true
}

func (c *trackTestClient) FrontendHTTPRequestRuleCreate(_ int64, _ string, rule models.HTTPRequestRule, _ string) error {
	c.httpRule = rule
	return nil
}

// An "ip" table holds IPv4 keys only, so IPv6 clients would never be tracked.
func TestReqTrackTableHoldsBothFamilies(t *testing.T) {
	client := &trackTestClient{}
	frontend := &models.Frontend{FrontendBase: models.FrontendBase{Name: "http", Mode: "http"}}
	require.NoError(t, ReqTrack{TableName: "RateLimit-1000", TrackKey: "src"}.Create(client, frontend, ""))
	require.NotNil(t, client.backend.StickTable)
	assert.Equal(t, "ipv6", client.backend.StickTable.Type)
	assert.Equal(t, "localinstance", client.backend.StickTable.Peers)
	assert.Equal(t, "http_req_rate(1000)", client.backend.StickTable.Store)
	assert.Equal(t, "src", client.httpRule.TrackScKey)
	assert.Equal(t, "RateLimit-1000", client.httpRule.TrackScTable)
}
