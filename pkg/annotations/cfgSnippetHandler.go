package annotations

import (
	"errors"
	"slices"
	"strings"

	"github.com/haproxytech/kubernetes-ingress/pkg/haproxy"
	"github.com/haproxytech/kubernetes-ingress/pkg/haproxy/api"
	"github.com/haproxytech/kubernetes-ingress/pkg/haproxy/instance"
	"github.com/haproxytech/kubernetes-ingress/pkg/store"
)

type ConfigSnippetHandler struct{}

func (h ConfigSnippetHandler) Update(k store.K8s, api haproxy.HAProxy, ann Annotations) error {
	// We get the configmap configsnippet value
	configmapCfgSnippetValue := getConfigmapConfigSnippet(k.BackendsWithNoConfigSnippets, api)
	// We pass the configmap config snippet value to be inserted at top of the comment section for every config snippet section
	return updateConfigSnippet(api, configmapCfgSnippetValue)
}

func getConfigmapConfigSnippet(backendsWithNoConfigSnippets map[string]struct{}, api api.HAProxyClient) []string {
	// configmap config snippet if any.
	configmapCfgSnippetValue := []string{}
	// configmap config snippet will be hold in special backend 'configmap' with origin 'configmap'
	if configmapCfgSnippet := cfgSnippet.backends["configmap"]["configmap"]; configmapCfgSnippet != nil &&
		configmapCfgSnippet.status != store.DELETED &&
		!configmapCfgSnippet.disabled {
		configmapCfgSnippetValue = configmapCfgSnippet.value
		// if any existing and enabled configmap configsnippet then add a special insertion for every existing backend
		// to replicate everywhere the configmap insertion.
		for _, backend := range api.BackendsGet() {
			if _, ok := backendsWithNoConfigSnippets[backend.Name]; ok {
				continue
			}
			if _, ok := cfgSnippet.backends[backend.Name]; !ok {
				cfgSnippet.backends[backend.Name] = map[string]*cfgData{
					"configmap-insertion": {status: store.ADDED},
				}
			}
		}
	}
	return configmapCfgSnippetValue
}

// cfgSnippetDisabled is logged once per sync for every config snippet HAProxy refused to
// parse. Such a snippet is dropped so the rest of the configuration can still load, which
// leaves its backend running without whatever the snippet provided - forwarded headers, an
// authentication gate, a health check - while the generated configuration looks complete,
// since what is missing from it left no trace. The parse error itself is reported once, on
// the sync that first rejected it, so it has long scrolled out of the logs by the time the
// missing behaviour is noticed. Restating the condition for as long as it lasts is what
// makes it findable.
const cfgSnippetDisabled = "config snippet from %s '%s' is disabled because HAProxy refused to parse it, so backend " +
	"'%s' runs without it. An unescaped '$' or backslash in a double-quoted argument is the usual cause: '$' starts " +
	"environment variable expansion and a backslash starts an escape sequence, so a literal one has to be written " +
	"'\\$' or '\\\\'"

// describeSnippetOrigin names the resource an origin key refers to, so a warning points at
// something that can be edited rather than at an internal key.
func describeSnippetOrigin(origin string) (kind, name string) {
	switch {
	case strings.HasPrefix(origin, INGRESS_NAME_PREFIX):
		return "ingress", strings.TrimPrefix(origin, INGRESS_NAME_PREFIX)
	case strings.HasPrefix(origin, SERVICE_NAME_PREFIX):
		return "service", strings.TrimPrefix(origin, SERVICE_NAME_PREFIX)
	case strings.HasPrefix(origin, "configmap"):
		return "configmap", origin
	}
	return "origin", origin
}

// reloadIf asks for a reload and remembers it until a sync succeeds.
func reloadIf(needed bool, reason string, args ...any) {
	cfgSnippet.reloadPending = cfgSnippet.reloadPending || needed
	instance.ReloadIf(needed, reason, args...)
}

func updateConfigSnippet(api api.HAProxyClient, configmapCfgSnippetValue []string) error {
	var errs []error
	// Then we iterate over each backend
	for backend, cfgDataByOrigin := range cfgSnippet.backends {
		// We must remove any previous cfgSnippet insertion.
		var err error
		if backend != "configmap" {
			err = api.BackendCfgSnippetSet(backend, nil)
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		var serviceCfgSnippetValue []string
		for origin, cfgData := range cfgDataByOrigin {
			//
			if strings.HasPrefix(origin, SERVICE_NAME_PREFIX) && !cfgData.disabled && cfgData.status != store.DELETED {
				serviceCfgSnippetValue = cfgData.value
				break
			}
		}
		// If any configmap config snippet insert it at top level of config snippet.
		cfgSnippetvalue := slices.Concat(configmapCfgSnippetValue, serviceCfgSnippetValue)
		// Then we can iterate over each config snippet coming from different origin.
		// but first, we need to sort them by orderPriority
		// Now proceed as usual
		for _, origin := range sortedOrigins(cfgDataByOrigin) {
			cfgData := cfgDataByOrigin[origin]
			if cfgData.disabled {
				kind, name := describeSnippetOrigin(origin)
				logger.Warningf(cfgSnippetDisabled, kind, name, backend)
				reloadIf(
					cfgData.status == store.ADDED || cfgData.status == store.MODIFIED,
					"config snippet from %s has been disabled", origin,
				)
				continue
			}
			reloadIf(cfgData.status != store.EMPTY,
				"config snippet from %s has been created/modified/deleted", origin)

			// The configsnippet has not been reseen so delete it.
			if cfgData.status == store.DELETED {
				delete(cfgSnippet.backends[backend], origin)
				continue
			}
			if origin != "configmap" && !strings.HasPrefix(origin, SERVICE_NAME_PREFIX) {
				reloadIf(len(cfgData.updated) > 0,
					"config snippet from %s has been updated", origin)

				cfgSnippetvalue = append(cfgSnippetvalue, cfgData.value...)
			}
			cfgData.updated = nil
			// Mark the configsnippet to be deleted if not reseen
			// Will be reset to EMPTY state if reseen in Process function.
			cfgData.status = store.DELETED
		}
		if backend != "configmap" {
			// Then insert it.
			err = api.BackendCfgSnippetSet(backend, cfgSnippetvalue)
			if err != nil {
				errs = append(errs, err)
			}
		}
		// When backend contains no more configsnippet just remove the corresponding map entry
		if len(cfgSnippet.backends[backend]) == 0 {
			delete(cfgSnippet.backends, backend)
		}
	}
	return errors.Join(errs...)
}
