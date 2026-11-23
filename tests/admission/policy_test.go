package admission

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/runtime/schema"
	utiljson "k8s.io/apimachinery/pkg/util/json"
	"k8s.io/apiserver/pkg/admission"
)

const (
	sandboxPolicy = "tahiti-sandboxes"
	jobPolicy     = "tahiti-checksum-jobs"
	networkPolicy = "tahiti-network-policies"
)

var (
	sandboxes = schema.GroupVersionResource{Group: "agents.x-k8s.io", Version: "v1beta1", Resource: "sandboxes"}
	jobs      = schema.GroupVersionResource{Group: "batch", Version: "v1", Resource: "jobs"}
	policies  = schema.GroupVersionResource{Group: "networking.k8s.io", Version: "v1", Resource: "networkpolicies"}
	// The policy each fixture's kind is decided by.
	byKind = map[string]struct {
		policy   string
		resource schema.GroupVersionResource
	}{
		"Sandbox":       {sandboxPolicy, sandboxes},
		"Job":           {jobPolicy, jobs},
		"NetworkPolicy": {networkPolicy, policies},
	}
)

func load(t *testing.T) *Policies {
	t.Helper()
	loaded, err := Load(filepath.Join("..", "..", "deploy", "service", "admission.yaml"))
	if err != nil {
		t.Fatalf("loading the policies: %v", err)
	}
	return loaded
}

// fixture reads a manifest the driver or the backend rendered, as the API
// server holds it: in the sandbox namespace, with integers as int64.
func fixture(t *testing.T, name string) map[string]any {
	t.Helper()
	content, err := os.ReadFile(filepath.Join("fixtures", name))
	if err != nil {
		t.Fatalf("reading %s: %v", name, err)
	}
	var object map[string]any
	if err := utiljson.Unmarshal(content, &object); err != nil {
		t.Fatalf("decoding %s: %v", name, err)
	}
	object["metadata"].(map[string]any)["namespace"] = SandboxNamespace
	return object
}

func decide(t *testing.T, loaded *Policies, object map[string]any, username string, operation admission.Operation) Decision {
	t.Helper()
	kind := object["kind"].(string)
	target := byKind[kind]
	version := schema.FromAPIVersionAndKind(object["apiVersion"].(string), kind)
	decision, err := loaded.Decide(target.policy, Request{
		Resource:  target.resource,
		Kind:      version,
		Operation: operation,
		Username:  username,
		Object:    object,
	})
	if err != nil {
		t.Fatalf("%v", err)
	}
	return decision
}

// at returns the map at path below object, creating nothing.
func at(object map[string]any, path ...string) map[string]any {
	current := object
	for _, key := range path {
		current = current[key].(map[string]any)
	}
	return current
}

func pod(object map[string]any) map[string]any {
	return at(object, "spec", "podTemplate", "spec")
}

func jobPod(object map[string]any) map[string]any {
	return at(object, "spec", "template", "spec")
}

func first(spec map[string]any, field string) map[string]any {
	return spec[field].([]any)[0].(map[string]any)
}

var fixtures = []string{
	"sandbox-ephemeral.json",
	"sandbox-claim.json",
	"job-checksum.json",
	"networkpolicy-isolation.json",
	"networkpolicy-guest-ingress.json",
	"networkpolicy-guest-egress.json",
}

func TestTheServicesOwnManifestsAreAdmitted(t *testing.T) {
	loaded := load(t)
	for _, name := range fixtures {
		for _, operation := range []admission.Operation{admission.Create, admission.Update} {
			decision := decide(t, loaded, fixture(t, name), ServiceAccount, operation)
			if !decision.Matched || !decision.Allowed() {
				t.Errorf("%s (%s): matched %v, refused %v", name, operation, decision.Matched, decision.Denials)
			}
		}
	}
}

// The API server adds defaults, and the Job strategy its selector and
// labels, before validating admission sees the object.
func TestDefaultsTheAPIServerAddsAreAdmitted(t *testing.T) {
	loaded := load(t)
	sandbox := fixture(t, "sandbox-claim.json")
	at(sandbox, "spec")["shutdownPolicy"] = "Retain"
	job := fixture(t, "job-checksum.json")
	spec := at(job, "spec")
	spec["completions"] = 1
	spec["parallelism"] = 1
	spec["completionMode"] = "NonIndexed"
	spec["suspend"] = false
	spec["manualSelector"] = false
	spec["podReplacementPolicy"] = "TerminatingOrFailed"
	spec["selector"] = map[string]any{"matchLabels": map[string]any{"batch.kubernetes.io/controller-uid": "0f6a2e3c"}}
	labels := at(job, "spec", "template", "metadata", "labels")
	labels["batch.kubernetes.io/controller-uid"] = "0f6a2e3c"
	labels["batch.kubernetes.io/job-name"] = "tahiti-sum-0123456789abcdef"
	labels["controller-uid"] = "0f6a2e3c"
	labels["job-name"] = "tahiti-sum-0123456789abcdef"
	template := jobPod(job)
	template["dnsPolicy"] = "ClusterFirst"
	template["schedulerName"] = "default-scheduler"
	template["terminationGracePeriodSeconds"] = 30
	first(template, "containers")["terminationMessagePath"] = "/dev/termination-log"
	for _, object := range []map[string]any{sandbox, job} {
		decision := decide(t, loaded, object, ServiceAccount, admission.Create)
		if !decision.Allowed() {
			t.Errorf("%s with defaults refused: %v", object["kind"], decision.Denials)
		}
	}
}

func TestTheCallersImageIsTheOnlyFreeSandboxField(t *testing.T) {
	loaded := load(t)
	sandbox := fixture(t, "sandbox-ephemeral.json")
	first(pod(sandbox), "containers")["image"] = "registry.test/another@sha256:" + strings.Repeat("2", 64)
	if decision := decide(t, loaded, sandbox, ServiceAccount, admission.Create); !decision.Allowed() {
		t.Errorf("another image refused: %v", decision.Denials)
	}
}

func TestOtherIdentitiesAreNotMatched(t *testing.T) {
	loaded := load(t)
	sandbox := fixture(t, "sandbox-ephemeral.json")
	pod(sandbox)["runtimeClassName"] = "runc"
	for _, username := range []string{
		"system:serviceaccount:tahiti-system:other",
		"system:serviceaccount:agent-sandbox-system:agent-sandbox-controller",
		"kubernetes-admin",
	} {
		if decision := decide(t, loaded, sandbox, username, admission.Create); decision.Matched {
			t.Errorf("%s matched: %v", username, decision.Denials)
		}
	}
}

type mutation struct {
	name   string
	change func(map[string]any)
}

// refusesEach requires every mutation of the base fixture to be refused.
// With TAHITI_ADMISSION_MUTANTS naming a directory, it also writes each
// mutated manifest there, so a live cluster can be shown to refuse the same
// ones (ADR-060).
func refusesEach(t *testing.T, base string, mutations []mutation) {
	t.Helper()
	loaded := load(t)
	out := os.Getenv("TAHITI_ADMISSION_MUTANTS")
	for _, mutation := range mutations {
		t.Run(mutation.name, func(t *testing.T) {
			object := fixture(t, base)
			mutation.change(object)
			decision := decide(t, loaded, object, ServiceAccount, admission.Create)
			if !decision.Matched || decision.Allowed() {
				t.Errorf("admitted: %s", mutation.name)
			}
			if out != "" {
				name := strings.TrimSuffix(base, ".json") + "--" + strings.ReplaceAll(mutation.name, " ", "-") + ".json"
				content, err := json.MarshalIndent(object, "", "  ")
				if err != nil {
					t.Fatalf("encoding %s: %v", name, err)
				}
				if err := os.WriteFile(filepath.Join(out, name), content, 0o600); err != nil {
					t.Fatalf("writing %s: %v", name, err)
				}
			}
		})
	}
}

func TestEveryHardenedSandboxFieldIsEnforced(t *testing.T) {
	container := func(object map[string]any) map[string]any { return first(pod(object), "containers") }
	security := func(object map[string]any) map[string]any { return at(container(object), "securityContext") }
	volumes := func(object map[string]any) []any { return pod(object)["volumes"].([]any) }
	refusesEach(t, "sandbox-claim.json", []mutation{
		{"runc runtime class", func(o map[string]any) { pod(o)["runtimeClassName"] = "runc" }},
		{"no runtime class", func(o map[string]any) { delete(pod(o), "runtimeClassName") }},
		{"another node selector", func(o map[string]any) {
			pod(o)["nodeSelector"] = map[string]any{"kubernetes.io/os": "linux"}
		}},
		{"no node selector", func(o map[string]any) { delete(pod(o), "nodeSelector") }},
		{"a node name", func(o map[string]any) { pod(o)["nodeName"] = "aks-system-0" }},
		{"an affinity", func(o map[string]any) { pod(o)["affinity"] = map[string]any{} }},
		{"a broader toleration", func(o map[string]any) {
			pod(o)["tolerations"] = []any{map[string]any{"operator": "Exists"}}
		}},
		{"a service-account token", func(o map[string]any) { pod(o)["automountServiceAccountToken"] = true }},
		{"no token setting", func(o map[string]any) { delete(pod(o), "automountServiceAccountToken") }},
		{"a service account", func(o map[string]any) { pod(o)["serviceAccountName"] = "tahiti" }},
		{"host network", func(o map[string]any) { pod(o)["hostNetwork"] = true }},
		{"host PID", func(o map[string]any) { pod(o)["hostPID"] = true }},
		{"host IPC", func(o map[string]any) { pod(o)["hostIPC"] = true }},
		{"host users", func(o map[string]any) { pod(o)["hostUsers"] = true }},
		{"a shared process namespace", func(o map[string]any) { pod(o)["shareProcessNamespace"] = true }},
		{"host aliases", func(o map[string]any) { pod(o)["hostAliases"] = []any{} }},
		{"root user", func(o map[string]any) { at(pod(o), "securityContext")["runAsUser"] = 0 }},
		{"root allowed", func(o map[string]any) { at(pod(o), "securityContext")["runAsNonRoot"] = false }},
		{"unconfined seccomp", func(o map[string]any) {
			at(pod(o), "securityContext")["seccompProfile"] = map[string]any{"type": "Unconfined"}
		}},
		{"privileged", func(o map[string]any) { security(o)["privileged"] = true }},
		{"privilege escalation", func(o map[string]any) { security(o)["allowPrivilegeEscalation"] = true }},
		{"writable root", func(o map[string]any) { security(o)["readOnlyRootFilesystem"] = false }},
		{"an added capability", func(o map[string]any) {
			security(o)["capabilities"] = map[string]any{"drop": []any{"ALL"}, "add": []any{"NET_ADMIN"}}
		}},
		{"capabilities kept", func(o map[string]any) { delete(security(o), "capabilities") }},
		{"container root user", func(o map[string]any) { security(o)["runAsUser"] = 0 }},
		{"a second container", func(o map[string]any) {
			pod(o)["containers"] = append(pod(o)["containers"].([]any), map[string]any{"name": "side", "image": "x"})
		}},
		{"an init container", func(o map[string]any) {
			pod(o)["initContainers"] = []any{map[string]any{"name": "init", "image": "x"}}
		}},
		{"an ephemeral container", func(o map[string]any) {
			pod(o)["ephemeralContainers"] = []any{map[string]any{"name": "debug", "image": "x"}}
		}},
		{"another command", func(o map[string]any) { container(o)["command"] = []any{"/bin/sh"} }},
		{"arguments", func(o map[string]any) { container(o)["args"] = []any{"--debug"} }},
		{"environment", func(o map[string]any) {
			container(o)["env"] = []any{map[string]any{"name": "A", "value": "b"}}
		}},
		{"a host port", func(o map[string]any) { first(container(o), "ports")["hostPort"] = 7443 }},
		{"another port", func(o map[string]any) { first(container(o), "ports")["containerPort"] = 22 }},
		{"larger resources", func(o map[string]any) {
			at(container(o), "resources", "limits")["memory"] = "64Gi"
		}},
		{"a host path", func(o map[string]any) {
			pod(o)["volumes"] = append(volumes(o), map[string]any{"name": "host", "hostPath": map[string]any{"path": "/"}})
		}},
		{"another Secret", func(o map[string]any) {
			volumes(o)[2].(map[string]any)["secret"].(map[string]any)["secretName"] = "tahiti-tls"
		}},
		{"a bundle with more keys", func(o map[string]any) {
			secret := volumes(o)[2].(map[string]any)["secret"].(map[string]any)
			secret["items"] = append(secret["items"].([]any), map[string]any{"key": "token", "path": "token"})
		}},
		{"no bundle", func(o map[string]any) { pod(o)["volumes"] = volumes(o)[:2] }},
		{"a claim other than the labelled one", func(o map[string]any) {
			volumes(o)[0].(map[string]any)["persistentVolumeClaim"] = map[string]any{
				"claimName": "tahiti-ws-ffffffffffffffffffffffffffffffff",
			}
		}},
		{"a claim of another kind", func(o map[string]any) {
			labels := at(o, "metadata", "labels")
			labels["tahiti.dev/workspace-claim"] = "data"
			volumes(o)[0].(map[string]any)["persistentVolumeClaim"] = map[string]any{"claimName": "data"}
		}},
		{"a claim without its label", func(o map[string]any) {
			delete(at(o, "metadata", "labels"), "tahiti.dev/workspace-claim")
		}},
		{"a writable bundle", func(o map[string]any) {
			container(o)["volumeMounts"].([]any)[2].(map[string]any)["readOnly"] = false
		}},
		{"another mount", func(o map[string]any) {
			container(o)["volumeMounts"].([]any)[1].(map[string]any)["mountPath"] = "/etc"
		}},
		{"unleased", func(o map[string]any) {
			delete(at(o, "metadata", "labels"), "tahiti.dev/lease")
			delete(at(o, "spec", "podTemplate", "metadata", "labels"), "tahiti.dev/lease")
		}},
		{"a pod outside the isolation policy", func(o map[string]any) {
			delete(at(o, "spec", "podTemplate", "metadata", "labels"), "app.kubernetes.io/managed-by")
		}},
		{"a service", func(o map[string]any) { at(o, "spec")["service"] = true }},
		{"claim templates", func(o map[string]any) { at(o, "spec")["volumeClaimTemplates"] = []any{} }},
		{"a shutdown that deletes", func(o map[string]any) { at(o, "spec")["shutdownPolicy"] = "Delete" }},
		{"a Kata annotation on the pod", func(o map[string]any) {
			at(o, "spec", "podTemplate", "metadata")["annotations"] = map[string]any{
				"io.katacontainers.config.hypervisor.kernel_params": "init=/bin/sh",
			}
		}},
		{"an AppArmor annotation on the pod", func(o map[string]any) {
			at(o, "spec", "podTemplate", "metadata")["annotations"] = map[string]any{
				"container.apparmor.security.beta.kubernetes.io/workload": "unconfined",
			}
		}},
		{"an annotation on the sandbox", func(o map[string]any) {
			at(o, "metadata")["annotations"] = map[string]any{"agents.x-k8s.io/any": "x"}
		}},
		{"another pod template field", func(o map[string]any) {
			at(o, "spec", "podTemplate", "metadata")["name"] = "chosen"
		}},
	})
}

func TestEveryChecksumJobFieldIsEnforced(t *testing.T) {
	container := func(object map[string]any) map[string]any { return first(jobPod(object), "containers") }
	security := func(object map[string]any) map[string]any { return at(container(object), "securityContext") }
	refusesEach(t, "job-checksum.json", []mutation{
		{"another image", func(o map[string]any) { container(o)["image"] = "docker.io/library/busybox:latest" }},
		{"another script", func(o map[string]any) {
			command := container(o)["command"].([]any)
			command[2] = strings.Replace(command[2].(string), "sha256sum", "cat", 1)
		}},
		{"another shell", func(o map[string]any) { container(o)["command"].([]any)[0] = "/bin/bash" }},
		{"arguments", func(o map[string]any) { container(o)["args"] = []any{"x"} }},
		{"environment", func(o map[string]any) {
			container(o)["env"] = []any{map[string]any{"name": "A", "value": "b"}}
		}},
		{"DAC_READ_SEARCH", func(o map[string]any) {
			security(o)["capabilities"] = map[string]any{"drop": []any{"ALL"}, "add": []any{"DAC_READ_SEARCH"}}
		}},
		{"another capability", func(o map[string]any) {
			security(o)["capabilities"] = map[string]any{"drop": []any{"ALL"}, "add": []any{"DAC_OVERRIDE", "SYS_ADMIN"}}
		}},
		{"privileged", func(o map[string]any) { security(o)["privileged"] = true }},
		{"privilege escalation", func(o map[string]any) { security(o)["allowPrivilegeEscalation"] = true }},
		{"writable root", func(o map[string]any) { security(o)["readOnlyRootFilesystem"] = false }},
		{"a writable mount", func(o map[string]any) {
			first(container(o), "volumeMounts")["readOnly"] = false
		}},
		{"a writable claim", func(o map[string]any) {
			at(first(jobPod(o), "volumes"), "persistentVolumeClaim")["readOnly"] = false
		}},
		{"a Secret", func(o map[string]any) {
			jobPod(o)["volumes"] = []any{map[string]any{"name": "workspace", "secret": map[string]any{"secretName": "tahiti-tls"}}}
		}},
		{"a second volume", func(o map[string]any) {
			jobPod(o)["volumes"] = append(jobPod(o)["volumes"].([]any), map[string]any{"name": "x", "emptyDir": map[string]any{}})
		}},
		{"a host path", func(o map[string]any) {
			jobPod(o)["volumes"] = []any{map[string]any{"name": "workspace", "hostPath": map[string]any{"path": "/"}}}
		}},
		{"a claim of another kind", func(o map[string]any) {
			at(first(jobPod(o), "volumes"), "persistentVolumeClaim")["claimName"] = "data"
		}},
		{"a service-account token", func(o map[string]any) { jobPod(o)["automountServiceAccountToken"] = true }},
		{"a service account", func(o map[string]any) { jobPod(o)["serviceAccountName"] = "tahiti" }},
		{"host network", func(o map[string]any) { jobPod(o)["hostNetwork"] = true }},
		{"host PID", func(o map[string]any) { jobPod(o)["hostPID"] = true }},
		{"a node name", func(o map[string]any) { jobPod(o)["nodeName"] = "aks-sandbox-0" }},
		{"a toleration", func(o map[string]any) {
			jobPod(o)["tolerations"] = []any{map[string]any{"operator": "Exists"}}
		}},
		{"a runtime class", func(o map[string]any) { jobPod(o)["runtimeClassName"] = "runc" }},
		{"an init container", func(o map[string]any) {
			jobPod(o)["initContainers"] = []any{map[string]any{"name": "init", "image": "x"}}
		}},
		{"larger resources", func(o map[string]any) {
			at(container(o), "resources", "limits")["memory"] = "64Gi"
		}},
		{"retries", func(o map[string]any) { at(o, "spec")["backoffLimit"] = 1 }},
		{"no deadline", func(o map[string]any) { delete(at(o, "spec"), "activeDeadlineSeconds") }},
		{"a deadline past the bound", func(o map[string]any) { at(o, "spec")["activeDeadlineSeconds"] = 1801 }},
		{"parallel runs", func(o map[string]any) { at(o, "spec")["parallelism"] = 4 }},
		{"another name", func(o map[string]any) { at(o, "metadata")["name"] = "debug" }},
		{"an annotation on the job", func(o map[string]any) {
			at(o, "metadata")["annotations"] = map[string]any{"x": "y"}
		}},
		{"an annotation on the reader pod", func(o map[string]any) {
			at(o, "spec", "template", "metadata")["annotations"] = map[string]any{
				"container.apparmor.security.beta.kubernetes.io/checksum": "unconfined",
			}
		}},
		// A Job without labels takes its pod template's, so only a template
		// without the label is a job the backend did not render.
		{"pods without the component label", func(o map[string]any) {
			delete(at(o, "spec", "template", "metadata", "labels"), "tahiti.dev/component")
		}},
		{"no component label", func(o map[string]any) {
			delete(at(o, "metadata", "labels"), "tahiti.dev/component")
			delete(at(o, "spec", "template", "metadata", "labels"), "tahiti.dev/component")
		}},
	})
}

func TestOnlyTheThreeExactNetworkPoliciesAreAdmitted(t *testing.T) {
	refusesEach(t, "networkpolicy-isolation.json", []mutation{
		{"an allow-all policy", func(o map[string]any) {
			at(o, "metadata")["name"] = "allow-all"
			at(o, "spec")["egress"] = []any{map[string]any{}}
		}},
		{"isolation with an egress rule", func(o map[string]any) { at(o, "spec")["egress"] = []any{map[string]any{}} }},
		{"isolation for ingress only", func(o map[string]any) { at(o, "spec")["policyTypes"] = []any{"Ingress"} }},
		{"isolation of fewer pods", func(o map[string]any) {
			at(o, "spec")["podSelector"] = map[string]any{"matchLabels": map[string]any{"tahiti.dev/tenant": "a"}}
		}},
		{"another label", func(o map[string]any) { at(o, "metadata", "labels")["extra"] = "x" }},
	})
	refusesEach(t, "networkpolicy-guest-egress.json", []mutation{
		{"another port", func(o map[string]any) {
			first(first(at(o, "spec"), "egress"), "ports")["port"] = 443
		}},
		{"a port range", func(o map[string]any) {
			first(first(at(o, "spec"), "egress"), "ports")["endPort"] = 9000
		}},
		{"anywhere", func(o map[string]any) { delete(first(at(o, "spec"), "egress"), "to") }},
		{"any namespace", func(o map[string]any) {
			delete(first(first(at(o, "spec"), "egress"), "to"), "namespaceSelector")
		}},
		{"a second rule", func(o map[string]any) {
			at(o, "spec")["egress"] = append(at(o, "spec")["egress"].([]any), map[string]any{})
		}},
	})
	refusesEach(t, "networkpolicy-guest-ingress.json", []mutation{
		{"from anywhere", func(o map[string]any) { delete(first(at(o, "spec"), "ingress"), "from") }},
		{"another port", func(o map[string]any) {
			first(first(at(o, "spec"), "ingress"), "ports")["port"] = 22
		}},
		{"from another namespace", func(o map[string]any) {
			at(first(first(at(o, "spec"), "ingress"), "from"), "namespaceSelector", "matchLabels")["kubernetes.io/metadata.name"] = "default"
		}},
	})
}

func TestTheBindingsDenyInTheSandboxNamespaceOnly(t *testing.T) {
	loaded := load(t)
	if len(loaded.Policies) != 3 || len(loaded.Bindings) != 3 {
		t.Fatalf("%d policies and %d bindings", len(loaded.Policies), len(loaded.Bindings))
	}
	for name, policy := range loaded.Policies {
		binding := loaded.Bindings[name]
		if binding == nil || binding.Spec.PolicyName != name {
			t.Fatalf("%s has no binding", name)
		}
		if len(binding.Spec.ValidationActions) != 1 || binding.Spec.ValidationActions[0] != "Deny" {
			t.Errorf("%s binding: %v", name, binding.Spec.ValidationActions)
		}
		selector := binding.Spec.MatchResources.NamespaceSelector.MatchLabels
		if len(selector) != 1 || selector["kubernetes.io/metadata.name"] != SandboxNamespace {
			t.Errorf("%s binding selects %v", name, selector)
		}
		if policy.Spec.FailurePolicy == nil || *policy.Spec.FailurePolicy != "Fail" {
			t.Errorf("%s does not fail closed", name)
		}
		conditions := policy.Spec.MatchConditions
		if len(conditions) != 1 || !strings.Contains(conditions[0].Expression, "'"+ServiceAccount+"'") {
			t.Errorf("%s does not match exactly the service account: %v", name, conditions)
		}
	}
}
