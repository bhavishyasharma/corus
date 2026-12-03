{{/* The NF's objects are named corus-<nf>…: the VNFD's mcio_identification_data names them. */}}
{{- define "nf.name" -}}{{ .Values.nf.name }}{{- end -}}
{{- define "nf.port.mns" -}}8080{{- end -}}
{{- define "nf.port.store" -}}5432{{- end -}}

{{- define "nf.labels" -}}
app.kubernetes.io/part-of: corus
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version }}
{{- end -}}

{{- define "nf.selector.worker" -}}
app.kubernetes.io/name: {{ include "nf.name" . }}
app.kubernetes.io/component: {{ .Values.nf.nf }}
{{- end -}}

{{- define "nf.selector.store" -}}
app.kubernetes.io/name: {{ include "nf.name" . }}
app.kubernetes.io/component: store
{{- end -}}

{{/* The store's password: kept from an earlier install, else new. */}}
{{- define "nf.store.password" -}}
{{- $existing := lookup "v1" "Secret" .Release.Namespace (printf "%s-store" (include "nf.name" .)) -}}
{{- if and $existing $existing.data (index $existing.data "password") -}}
{{- index $existing.data "password" | b64dec -}}
{{- else -}}
{{- randAlphaNum 32 -}}
{{- end -}}
{{- end -}}
