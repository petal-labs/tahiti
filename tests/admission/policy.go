// Package admission evaluates deploy/service/admission.yaml (ADR-060) with
// the API server's own validating admission policy compiler, against the
// manifests the driver and the volume backend render (fixtures/).
package admission

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	utilyaml "k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/apiserver/pkg/admission"
	"k8s.io/apiserver/pkg/admission/plugin/cel"
	"k8s.io/apiserver/pkg/admission/plugin/policy/validating"
	"k8s.io/apiserver/pkg/admission/plugin/webhook/matchconditions"
	celconfig "k8s.io/apiserver/pkg/apis/cel"
	"k8s.io/apiserver/pkg/authentication/user"
	"k8s.io/apiserver/pkg/cel/environment"
)

// SandboxNamespace is the only namespace the policies select.
const SandboxNamespace = "tahiti-sandboxes"

// ServiceAccount is the identity the policies apply to.
const ServiceAccount = "system:serviceaccount:tahiti-system:tahiti"

// Policies holds each policy of the manifest and its binding, by name.
type Policies struct {
	Policies map[string]*admissionregistrationv1.ValidatingAdmissionPolicy
	Bindings map[string]*admissionregistrationv1.ValidatingAdmissionPolicyBinding
}

// Load reads every policy and binding in the manifest at path, refusing
// any other kind of document.
func Load(path string) (*Policies, error) {
	content, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	loaded := &Policies{
		Policies: map[string]*admissionregistrationv1.ValidatingAdmissionPolicy{},
		Bindings: map[string]*admissionregistrationv1.ValidatingAdmissionPolicyBinding{},
	}
	decoder := utilyaml.NewYAMLOrJSONDecoder(bytes.NewReader(content), 4096)
	for {
		var document unstructured.Unstructured
		if err := decoder.Decode(&document.Object); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, err
		}
		if len(document.Object) == 0 {
			continue
		}
		switch document.GetKind() {
		case "ValidatingAdmissionPolicy":
			var policy admissionregistrationv1.ValidatingAdmissionPolicy
			if err := runtime.DefaultUnstructuredConverter.FromUnstructured(document.Object, &policy); err != nil {
				return nil, err
			}
			loaded.Policies[policy.Name] = &policy
		case "ValidatingAdmissionPolicyBinding":
			var binding admissionregistrationv1.ValidatingAdmissionPolicyBinding
			if err := runtime.DefaultUnstructuredConverter.FromUnstructured(document.Object, &binding); err != nil {
				return nil, err
			}
			loaded.Bindings[binding.Name] = &binding
		default:
			return nil, fmt.Errorf("unexpected %s in the admission manifest", document.GetKind())
		}
	}
	return loaded, nil
}

// Decision is what one policy decided about one request.
type Decision struct {
	// Matched is false when the policy did not apply to the request.
	Matched bool
	// Denials holds the message of every validation that refused it.
	Denials []string
}

// Allowed reports whether the request was admitted.
func (d Decision) Allowed() bool { return len(d.Denials) == 0 }

// Request is one admission request for an object in the sandbox namespace.
type Request struct {
	Resource  schema.GroupVersionResource
	Kind      schema.GroupVersionKind
	Operation admission.Operation
	Username  string
	Object    map[string]any
}

// Decide evaluates the named policy on request as the API server does:
// its match conditions, then its variables and validations, within the
// runtime cost budget.
func (p *Policies) Decide(name string, request Request) (Decision, error) {
	policy, ok := p.Policies[name]
	if !ok {
		return Decision{}, fmt.Errorf("no policy %s", name)
	}
	object := &unstructured.Unstructured{Object: request.Object}
	attributes := admission.NewAttributesRecord(
		object, nil, request.Kind, SandboxNamespace, object.GetName(), request.Resource, "",
		request.Operation, &metav1.CreateOptions{}, false, &user.DefaultInfo{Name: request.Username},
	)
	versioned := &admission.VersionedAttributes{
		Attributes:      attributes,
		VersionedKind:   request.Kind,
		VersionedObject: object,
	}
	namespace := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
		Name:   SandboxNamespace,
		Labels: map[string]string{"kubernetes.io/metadata.name": SandboxNamespace},
	}}
	result := compile(policy).Validate(
		context.Background(), request.Resource, versioned, nil, namespace,
		celconfig.RuntimeCELCostBudget, nil,
	)
	decision := Decision{Matched: len(result.Decisions) > 0}
	for _, made := range result.Decisions {
		if made.Evaluation == validating.EvalError {
			return decision, fmt.Errorf("evaluating %s: %s", name, made.Message)
		}
		if made.Action == validating.ActionDeny {
			decision.Denials = append(decision.Denials, made.Message)
		}
	}
	return decision, nil
}

// compile builds a policy's validator exactly as the API server's
// validating admission policy plugin does (validating.compilePolicy in
// k8s.io/apiserver), for a policy without parameters or audit annotations.
func compile(policy *admissionregistrationv1.ValidatingAdmissionPolicy) validating.Validator {
	optionalVars := cel.OptionalVariableDeclarations{HasParams: false, HasAuthorizer: true}
	expressionOptionalVars := cel.OptionalVariableDeclarations{HasParams: false, HasAuthorizer: false}
	failurePolicy := policy.Spec.FailurePolicy
	compiler, err := cel.NewCompositedCompiler(environment.MustBaseEnvSet(environment.DefaultCompatibilityVersion()))
	if err != nil {
		return validating.NewValidator(nil, nil, nil, nil, failurePolicy, err)
	}
	variables := make([]cel.NamedExpressionAccessor, len(policy.Spec.Variables))
	for i, variable := range policy.Spec.Variables {
		variables[i] = &validating.Variable{Name: variable.Name, Expression: variable.Expression}
	}
	compiler.CompileAndStoreVariables(variables, optionalVars, environment.StoredExpressions)
	var matcher matchconditions.Matcher
	if conditions := policy.Spec.MatchConditions; len(conditions) > 0 {
		accessors := make([]cel.ExpressionAccessor, len(conditions))
		for i := range conditions {
			accessors[i] = (*matchconditions.MatchCondition)(&conditions[i])
		}
		matcher = matchconditions.NewMatcher(
			compiler.CompileCondition(accessors, optionalVars, environment.StoredExpressions),
			failurePolicy, "policy", "validate", policy.Name,
		)
	}
	validations := make([]cel.ExpressionAccessor, len(policy.Spec.Validations))
	messages := make([]cel.ExpressionAccessor, len(policy.Spec.Validations))
	for i, validation := range policy.Spec.Validations {
		validations[i] = &validating.ValidationCondition{
			Expression: validation.Expression,
			Message:    validation.Message,
			Reason:     validation.Reason,
		}
		if validation.MessageExpression != "" {
			messages[i] = &validating.MessageExpressionCondition{MessageExpression: validation.MessageExpression}
		}
	}
	return validating.NewValidator(
		compiler.CompileCondition(validations, optionalVars, environment.StoredExpressions),
		matcher,
		compiler.CompileCondition(nil, optionalVars, environment.StoredExpressions),
		compiler.CompileCondition(messages, expressionOptionalVars, environment.StoredExpressions),
		failurePolicy,
		nil,
	)
}
