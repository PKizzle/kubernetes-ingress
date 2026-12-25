package annotations

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/haproxytech/kubernetes-ingress/pkg/annotations/validators"
	"github.com/haproxytech/kubernetes-ingress/pkg/metrics"
	"github.com/haproxytech/kubernetes-ingress/pkg/store"
)

// Why a custom annotation is rejected, next to the reasons a rule gives in validators.
const (
	reasonRulesNotLoaded  = "rules_not_loaded"
	reasonUnknownPrefix   = "unknown_prefix"
	reasonEmptyValue      = "empty_value"
	reasonInvalidValue    = "invalid_value"
	reasonRenderFailed    = "render_failed"
	reasonIngressDisabled = "ingress_annotations_disabled"
	reasonSharedBackend   = "shared_backend"
	reasonNotApplied      = "not_applied"
)

// customOutcome is what became of an annotation that reached rendering.
// An empty reason means its configuration is in place.
type customOutcome struct {
	reason string
	detail string
}

type annotationSource struct {
	kind        string
	namespace   string
	name        string
	annotations map[string]string
}

var customRejections struct {
	denied  map[string]struct{}                         // backends blocked in this sync
	current map[metrics.RejectedCustomAnnotation]string // found in this sync, with the detail to log
	logged  map[metrics.RejectedCustomAnnotation]string
	enabled bool
	// Custom annotations of an Ingress are applied.
	onIngress bool
}

// DenyRejectedCustomAnnotations blocks the backends whose custom annotations cannot be applied.
func DenyRejectedCustomAnnotations(enabled, onIngress bool) {
	customRejections.enabled = enabled
	customRejections.onIngress = onIngress
	customRejections.logged = nil
	ResetCustomAnnotationRejections()
}

// ResetCustomAnnotationRejections forgets what the previous sync found.
func ResetCustomAnnotationRejections() {
	customRejections.denied = map[string]struct{}{}
	customRejections.current = map[metrics.RejectedCustomAnnotation]string{}
}

// RejectedCustomAnnotations lists the custom annotations the last sync could not apply,
// and logs those that were not in the list before.
func RejectedCustomAnnotations() []metrics.RejectedCustomAnnotation {
	for rejected, detail := range customRejections.current {
		if _, known := customRejections.logged[rejected]; !known {
			logger.Errorf("%s '%s/%s': custom annotation '%s' cannot be applied (%s): %s",
				rejected.Kind, rejected.Namespace, rejected.Name, rejected.Annotation, rejected.Reason, detail)
		}
	}
	customRejections.logged = customRejections.current
	return slices.Collect(maps.Keys(customRejections.current))
}

// Denied tells whether the backend must not serve because a custom annotation is missing from it.
func (a *CfgSnippet) Denied() bool {
	_, denied := customRejections.denied[a.backend]
	return denied
}

// logCustomFailure reports a failure on every sync, unless rejections are reported once.
func logCustomFailure(format string, args ...any) {
	if !customRejections.enabled {
		logger.Errorf(format, args...)
	}
}

func reject(source annotationSource, annotation, reason, detail string) {
	key := metrics.RejectedCustomAnnotation{
		Kind: source.kind, Namespace: source.namespace, Name: source.name, Annotation: annotation, Reason: reason,
	}
	if _, known := customRejections.current[key]; !known {
		customRejections.current[key] = detail
	}
}

func ingressSource(ingress *store.Ingress) annotationSource {
	return annotationSource{"Ingress", ingress.Namespace, ingress.Name, ingress.Annotations}
}

// configMapSource returns the main ConfigMap, whose annotations reach every frontend and backend.
func configMapSource(k store.K8s) annotationSource {
	if k.ConfigMaps.Main == nil {
		return annotationSource{kind: "ConfigMap"}
	}
	main := k.ConfigMaps.Main
	return annotationSource{"ConfigMap", main.Namespace, main.Name, main.Annotations}
}

// withoutIngressAnnotations drops the custom annotations an Ingress is not allowed to set.
func (a *CfgSnippet) withoutIngressAnnotations(customAnnotations map[string]string, prefix string) {
	if !customRejections.enabled || customRejections.onIngress || a.ingress == nil {
		return
	}
	for rule := range customAnnotations {
		_, onService := a.serviceAnnotations()[prefix+rule]
		if _, onIngress := a.ingress.Annotations[prefix+rule]; onIngress && !onService {
			delete(customAnnotations, rule)
		}
	}
}

func (a *CfgSnippet) serviceAnnotations() map[string]string {
	if a.service == nil {
		return nil
	}
	return a.service.Annotations
}

// rejectBackendAnnotations blocks the backend when one of its custom annotations left no
// configuration. It starts from the annotations as they are written, not from the rules, so
// that anything unexpected in between ends in a blocked backend and not in an open one.
func (a *CfgSnippet) rejectBackendAnnotations(k store.K8s, validator *validators.Validator, outcomes map[string]customOutcome) {
	// "configmap" is a placeholder, HAProxy has no such backend.
	if !customRejections.enabled || a.backend == "configmap" {
		return
	}
	deny := func(source annotationSource, annotation string, outcome customOutcome) {
		if outcome.reason == "" {
			return
		}
		customRejections.denied[a.backend] = struct{}{}
		reject(source, annotation, outcome.reason, strings.TrimSpace(fmt.Sprintf("backend '%s' is blocked. %s", a.backend, outcome.detail)))
	}

	// Same precedence as the rendering: Service, Ingress, ConfigMap.
	sources := []annotationSource{}
	if a.service != nil {
		sources = append(sources, annotationSource{"Service", a.service.Namespace, a.service.Name, a.service.Annotations})
	}
	if a.ingress != nil {
		sources = append(sources, ingressSource(a.ingress))
	}
	sources = append(sources, configMapSource(k))
	seen := map[string]struct{}{}
	for _, source := range sources {
		for annotation := range source.annotations {
			if _, overridden := seen[annotation]; !overridden {
				seen[annotation] = struct{}{}
				deny(source, annotation, a.backendOutcome(k, validator, source, a.ingress, annotation, outcomes))
			}
		}
	}

	// The backend is built from one Ingress. What the others ask for is not in it.
	for _, other := range a.sharedWith {
		source := ingressSource(other)
		for annotation, value := range source.annotations {
			if _, overridden := a.serviceAnnotations()[annotation]; overridden {
				continue
			}
			outcome := a.backendOutcome(k, validator, source, other, annotation, nil)
			if outcome.reason == reasonNotApplied {
				_, rule, _ := strings.Cut(annotation, "/")
				_, rendered := outcomes[rule]
				if own, ok := a.ingress.Annotations[annotation]; ok && own == value && rendered {
					continue
				}
				outcome = customOutcome{reasonSharedBackend, "It is built from Ingress '" + a.ingress.Name + "'"}
			}
			deny(source, annotation, outcome)
		}
	}
}

// backendOutcome returns why an annotation is missing from the backend, or no reason when it
// is in place, meant for another backend or not a custom annotation.
func (a *CfgSnippet) backendOutcome(k store.K8s, validator *validators.Validator, source annotationSource,
	ingress *store.Ingress, annotation string, outcomes map[string]customOutcome,
) customOutcome {
	section, name, _ := strings.Cut(annotation, ".")
	if (section != "backend" && section != "frontend") || !strings.Contains(name, "/") {
		return customOutcome{}
	}
	fromConfigMap := source.kind == "ConfigMap"
	if section == "frontend" {
		if fromConfigMap {
			return customOutcome{}
		}
		return customOutcome{validators.ReasonWrongSection, "Frontend annotations belong on the ConfigMap"}
	}
	if source.kind == "Ingress" && !customRejections.onIngress {
		return customOutcome{reasonIngressDisabled, "Set --enable-custom-annotations-on-ingress"}
	}

	filters := a.filterValues(ingress)
	outcome := ruleOutcome(validator, name, filters, a.siblings(k, source.kind, ingress), outcomes)
	// An annotation on the ConfigMap reaches every backend: a limited rule skips most of them.
	if outcome.reason == validators.ReasonOtherResource || (fromConfigMap && outcome.reason == validators.ReasonOutOfScope) {
		return customOutcome{}
	}
	return outcome
}

func ruleOutcome(validator *validators.Validator, name string, filters validators.FilterValues, siblings []string,
	outcomes map[string]customOutcome,
) customOutcome {
	prefix := validator.Prefix()
	if prefix == "" {
		return customOutcome{reasonRulesNotLoaded, "The object of --custom-validation-rules is missing or has no prefix"}
	}
	rule, ok := strings.CutPrefix(name, prefix)
	if !ok {
		return customOutcome{reasonUnknownPrefix, "The prefix is '" + prefix + "'"}
	}
	if reason := validator.RejectionReason(rule, filters, siblings); reason != "" {
		return customOutcome{reason: reason}
	}
	if outcome, rendered := outcomes[rule]; rendered {
		return outcome
	}
	return customOutcome{reason: reasonNotApplied}
}

// siblings names the other resources the same annotation reaches: the Services of the Ingress
// that carries it, or the backends of the other ports of the Service that carries it. A rule
// limited to one of them leaves the rest out on purpose.
func (a *CfgSnippet) siblings(k store.K8s, kind string, ingress *store.Ingress) []string {
	switch {
	case kind == "Service":
		return resourceNames(a.service)
	case kind != "Ingress":
		return nil
	}
	paths := []*store.IngressPath{}
	if ingress.DefaultBackend != nil {
		paths = append(paths, ingress.DefaultBackend)
	}
	for _, rule := range ingress.Rules {
		paths = slices.AppendSeq(paths, maps.Values(rule.Paths))
	}
	names := []string{}
	for _, path := range paths {
		if service, err := k.GetService(path.SvcNamespace, path.SvcName); err == nil {
			names = append(names, resourceNames(service)...)
		}
	}
	return names
}

// resourceNames returns the names a rule can use in `resources` for a Service.
func resourceNames(service *store.Service) []string {
	names := []string{service.Name}
	for _, port := range service.Ports {
		portName := port.Name
		if portName == "" {
			portName = fmt.Sprint(port.Port)
		}
		names = append(names, fmt.Sprintf("%s_svc_%s_%s", service.Namespace, service.Name, portName))
	}
	return names
}

// rejectFrontendAnnotations reports the custom annotations missing from a frontend. It blocks
// nothing: a frontend is shared by every application.
func (a *CfgSnippet) rejectFrontendAnnotations(k store.K8s, validator *validators.Validator, outcomes map[string]customOutcome) {
	if !customRejections.enabled {
		return
	}
	source := configMapSource(k)
	for annotation := range source.annotations {
		name, ok := strings.CutPrefix(annotation, "frontend.")
		if !ok || !strings.Contains(name, "/") {
			continue
		}
		filters := validators.FilterValues{Section: "frontend", Frontend: a.frontend}
		outcome := ruleOutcome(validator, name, filters, nil, outcomes)
		// The annotation reaches every frontend: a limited rule skips the others.
		if outcome.reason != "" && outcome.reason != validators.ReasonOutOfScope {
			reject(source, annotation, outcome.reason, strings.TrimSpace(fmt.Sprintf("frontend '%s' runs without it. %s", a.frontend, outcome.detail)))
		}
	}
}
