package annotations

import (
	"strings"

	"github.com/haproxytech/kubernetes-ingress/pkg/annotations/validators"
	"github.com/haproxytech/kubernetes-ingress/pkg/store"
)

func processCustomAnnotationsFrontend(customAnnotations map[string]string, a *CfgSnippet, validator *validators.Validator) (map[string]customOutcome, error) {
	haproxySection := "frontend"
	_, ok := cfgSnippet.frontendsCustom[a.frontend]
	if !ok {
		cfgSnippet.frontendsCustom[a.frontend] = map[string]*cfgData{}
	}
	// We have custom annotations, so we process them. in alphabetical order
	// to avoid issues with the order of processing.
	filterValues := validators.FilterValues{
		Section:  haproxySection,
		Frontend: a.frontend,
	}

	env := map[string]any{
		"FRONTEND": a.frontend,
	}
	keys := validator.GetSortedAnnotationKeys(
		customAnnotations, filterValues,
	)

	seen := make(map[string]struct{}, len(keys))
	outcomes := make(map[string]customOutcome, len(keys))
	for index, k := range keys {
		customAnnotationValue := customAnnotations[k]
		// If the custom annotation value is empty, we skip it.
		if customAnnotationValue == "" {
			outcomes[k] = customOutcome{reason: reasonEmptyValue}
			continue
		}
		outcomes[k] = customOutcome{}
		origin := validator.Prefix() + k
		prefix := ""
		// Validate the custom annotation
		var validationErr string
		if err := validator.ValidateInput(k, customAnnotationValue, haproxySection); err != nil {
			logCustomFailure("failed to validate custom annotation '%s' for %s '%s': %s", k, haproxySection, a.backend, err.Error())
			outcomes[k] = customOutcome{reasonInvalidValue, err.Error()}
			// continue
			validationErr = "# ERROR: " + strings.ReplaceAll(err.Error(), "\n", "\n  # ")
			customAnnotationValue = ""
			prefix = "# value:"
		}

		// check if this is fine for snippet removal
		// comment := "### " + a.backend + ":" + origin + COMMENT_ENDING
		comment := "### " + origin + COMMENT_ENDING
		rdata := []string{comment}
		if validationErr != "" {
			rdata = append(rdata, validationErr)
		}
		if customAnnotationValue != "" {
			result := ""
			var err error
			if prefix == "" {
				result, err = validator.GetResult(k, customAnnotationValue, env)
				if err != nil {
					logCustomFailure("failed to get result for custom annotation '%s' for backend '%s': %s", k, a.backend, err.Error())
					outcomes[k] = customOutcome{reasonRenderFailed, err.Error()}
					rdata = append(rdata, "# ERROR: "+strings.ReplaceAll(err.Error(), "\n", "\n  # "))
				}
			}
			// A template may legitimately render nothing: treat that like an empty value.
			if err == nil && result == "" {
				continue
			}
			if strings.HasPrefix(result, "#") {
				rdata = append(rdata, result)
			} else {
				rdata = append(rdata, prefix+result)
			}
		}
		seen[origin] = struct{}{}
		processConfigSnippetFrontendCustom(a.frontend, origin, rdata, len(keys)-index+1)
	}
	// Annotations that are no longer rendered must not keep their lines.
	dropUnseen(cfgSnippet.frontendsCustom[a.frontend], seen)

	return outcomes, nil
}

func processCustomAnnotationsBackend(customAnnotations map[string]string, a *CfgSnippet, validator *validators.Validator) map[string]customOutcome {
	haproxySection := "backend"
	_, ok := cfgSnippet.backends[a.backend]
	if !ok {
		cfgSnippet.backends[a.backend] = map[string]*cfgData{}
	}
	if len(customAnnotations) == 0 {
		return nil
	}
	// We have custom annotations, so we process them. in alphabetical order
	// to avoid issues with the order of processing.
	filterValues := a.filterValues(a.ingress)

	env := map[string]any{
		"BACKEND":  a.backend,
		"FRONTEND": a.frontend,
	}
	if a.ingress != nil {
		env["INGRESS"] = a.ingress.Name
	}
	if a.service != nil {
		env["SERVICE"] = a.service.Name
	}
	// TCP services and the default backend are not owned by an ingress.
	if ns := snippetNamespace(a); ns != "" {
		env["NAMESPACE"] = ns
	}
	keys := validator.GetSortedAnnotationKeys(
		customAnnotations, filterValues,
	)

	outcomes := make(map[string]customOutcome, len(keys))
	for index, k := range keys {
		customAnnotationValue := customAnnotations[k]
		// If the custom annotation value is empty, we skip it.
		if customAnnotationValue == "" {
			outcomes[k] = customOutcome{reason: reasonEmptyValue}
			continue
		}
		outcomes[k] = customOutcome{}
		origin := validator.Prefix() + k
		prefix := ""
		// Validate the custom annotation
		var validationErr string
		if err := validator.ValidateInput(k, customAnnotationValue, haproxySection); err != nil {
			logCustomFailure("failed to validate custom annotation '%s' for %s '%s': %s", k, haproxySection, a.backend, err.Error())
			outcomes[k] = customOutcome{reasonInvalidValue, err.Error()}
			// continue
			validationErr = "# ERROR: " + strings.ReplaceAll(err.Error(), "\n", "\n  # ")
			customAnnotationValue = ""
			prefix = "# value:"
		}

		// check if this is fine for snippet removal
		// comment := "### " + a.backend + ":" + origin + COMMENT_ENDING
		comment := "### " + origin + COMMENT_ENDING
		rdata := []string{comment}
		if validationErr != "" {
			rdata = append(rdata, validationErr)
		}
		if customAnnotationValue != "" {
			result := ""
			var err error
			if prefix == "" {
				result, err = validator.GetResult(k, customAnnotationValue, env)
				if err != nil {
					logCustomFailure("failed to get result for custom annotation '%s' for backend '%s': %s", k, a.backend, err.Error())
					outcomes[k] = customOutcome{reasonRenderFailed, err.Error()}
					rdata = append(rdata, "# ERROR: "+strings.ReplaceAll(err.Error(), "\n", "\n  # "))
				}
			}
			// A template may legitimately render nothing: treat that like an empty value.
			if err == nil && result == "" {
				continue
			}
			if strings.HasPrefix(result, "#") {
				rdata = append(rdata, result)
			} else {
				rdata = append(rdata, prefix+result)
			}
		}
		processConfigSnippet(a.backend, origin, rdata, len(keys)-index+1)
	}
	return outcomes
}

// filterValues describes the backend to the rules that are limited to some resources.
func (a *CfgSnippet) filterValues(ingress *store.Ingress) validators.FilterValues {
	filterValues := validators.FilterValues{
		Section:   "backend",
		Frontend:  a.frontend,
		Backend:   a.backend,
		Namespace: snippetNamespace(a),
	}
	if ingress != nil {
		filterValues.Ingress = ingress.Name
	}
	if a.service != nil {
		filterValues.Service = a.service.Name
	}
	return filterValues
}

// snippetNamespace returns the ingress namespace, falling back to the service one.
func snippetNamespace(a *CfgSnippet) string {
	if a.ingress != nil {
		return a.ingress.Namespace
	}
	if a.service != nil {
		return a.service.Namespace
	}
	return ""
}
