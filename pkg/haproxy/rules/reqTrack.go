package rules

import (
	"errors"
	"fmt"

	"github.com/haproxytech/client-native/v6/models"

	"github.com/haproxytech/kubernetes-ingress/pkg/controller/constants"
	"github.com/haproxytech/kubernetes-ingress/pkg/haproxy/api"
	"github.com/haproxytech/kubernetes-ingress/pkg/utils"
)

type ReqTrack struct {
	TableName   string
	TablePeriod *int64
	TableSize   *int64
	TrackKey    string
}

const (
	defaultPeriod    = "1s"
	defaultTableSize = "100k"
)

func (r ReqTrack) GetType() Type {
	return REQ_TRACK
}

func (r ReqTrack) Create(client api.HAProxyClient, frontend *models.Frontend, ingressACL string) error {
	if frontend.Mode == "tcp" {
		return errors.New("request Track cannot be configured in TCP mode")
	}
	err := r.applyDefaults()
	if err != nil {
		return err
	}

	// The table itself is declared once per reconciliation by RefreshRules.
	// Create rule
	httpRule := models.HTTPRequestRule{
		Type:                "track-sc",
		TrackScStickCounter: utils.PtrInt64(0),
		TrackScKey:          r.TrackKey,
		TrackScTable:        r.TableName,
	}
	return client.FrontendHTTPRequestRuleCreate(0, frontend.Name, httpRule, ingressACL)
}

// table returns the stick table this rule tracks requests in, with defaults applied.
func (r ReqTrack) table() (models.BackendBase, error) {
	if err := r.applyDefaults(); err != nil {
		return models.BackendBase{}, err
	}
	return models.BackendBase{
		From: constants.DefaultsSectionName,
		Name: r.TableName,
		StickTable: &models.ConfigStickTable{
			Peers: "localinstance",
			Type:  "ipv6",
			Size:  r.TableSize,
			Store: fmt.Sprintf("http_req_rate(%d)", *r.TablePeriod),
		},
	}, nil
}

func (r *ReqTrack) applyDefaults() error {
	if r.TablePeriod == nil {
		period, err := utils.ParseTime(defaultPeriod)
		if err != nil {
			return err
		}
		r.TablePeriod = utils.PtrInt64(*period)
	}
	if r.TableSize == nil {
		size, err := utils.ParseSize(defaultTableSize)
		if err != nil {
			return err
		}
		r.TableSize = size
	}
	return nil
}
