package ingress

import (
	"fmt"
	"strings"

	"github.com/haproxytech/kubernetes-ingress/pkg/annotations/common"
	"github.com/haproxytech/kubernetes-ingress/pkg/haproxy/rules"
	"github.com/haproxytech/kubernetes-ingress/pkg/store"
	"github.com/haproxytech/kubernetes-ingress/pkg/utils"
)

type SetHdr struct {
	rules    *rules.List
	name     string
	response bool
}

func NewReqSetHdr(n string, r *rules.List) *SetHdr {
	return &SetHdr{name: n, rules: r}
}

func NewResSetHdr(n string, r *rules.List) *SetHdr {
	return &SetHdr{name: n, rules: r, response: true}
}

func (a *SetHdr) GetName() string {
	return a.name
}

func (a *SetHdr) Process(k store.K8s, annotations ...map[string]string) error {
	if common.IsSet(a.name, annotations...) {
		utils.Once("deprecation-"+a.name, func() {
			logger.Warningf("DEPRECATED: annotation %q will be removed in a future version", a.name)
		})
	}
	input := common.GetValue(a.GetName(), annotations...)
	if input == "" {
		return nil
	}
	for _, param := range strings.Split(input, "\n") {
		if param == "" {
			continue
		}
		indexSpace := strings.IndexByte(param, ' ')
		if indexSpace == -1 {
			return fmt.Errorf("incorrect value '%s' in request-set-header annotation", param)
		}
		a.rules.Add(&rules.SetHdr{
			HdrName:   param[:indexSpace],
			HdrFormat: common.EnsureQuoted(param[indexSpace+1:]),
			Response:  a.response,
		})
	}
	return nil
}
