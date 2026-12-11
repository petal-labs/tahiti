{{/*
Validates that an image reference is strictly digest-pinned (@sha256:<64 hex>)
and contains no mutable tag. Fails Helm template rendering otherwise.
*/}}
{{- define "tahiti.requireDigest" -}}
{{- $ref := . -}}
{{- if not (regexMatch "^[^:@\\s]+(/[a-z0-9._-]+)+@sha256:[0-9a-f]{64}$" $ref) -}}
{{- fail (printf "Tahiti requires digest-pinned image references (<registry>/<repo>@sha256:<64 lowercase hex>); rejected: %q" $ref) -}}
{{- end -}}
{{- $ref -}}
{{- end -}}

{{/*
Validates that production runtimeClassName remains locked to kata-qemu (ADR-005).
*/}}
{{- define "tahiti.requireKata" -}}
{{- if ne .Values.runtimeClassName "kata-qemu" -}}
{{- fail (printf "Tahiti production deployments require runtimeClassName=kata-qemu (ADR-005); rejected: %q" .Values.runtimeClassName) -}}
{{- end -}}
{{- end -}}

{{/*
Common labels for Tahiti control-plane resources.
*/}}
{{- define "tahiti.labels" -}}
app.kubernetes.io/name: tahiti
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end -}}
