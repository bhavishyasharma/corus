{{/* The VNF's ports, fixed by its VNFD (VirtualCp additionalServiceData). */}}
{{- define "corus-amf.port.n2" -}}38412{{- end -}}
{{- define "corus-amf.port.sbi" -}}8000{{- end -}}
{{- define "corus-amf.port.mns" -}}8080{{- end -}}
{{- define "corus-amf.port.store" -}}5432{{- end -}}

{{- define "corus-amf.labels" -}}
app.kubernetes.io/part-of: corus
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version }}
{{- end -}}

{{- define "corus-amf.selector.amf" -}}
app.kubernetes.io/name: corus-amf
app.kubernetes.io/component: amf
{{- end -}}

{{- define "corus-amf.selector.store" -}}
app.kubernetes.io/name: corus-amf
app.kubernetes.io/component: store
{{- end -}}

{{/* The store's password: kept from an earlier install, else new. */}}
{{- define "corus-amf.store.password" -}}
{{- $existing := lookup "v1" "Secret" .Release.Namespace "corus-amf-store" -}}
{{- if and $existing $existing.data (index $existing.data "password") -}}
{{- index $existing.data "password" | b64dec -}}
{{- else -}}
{{- randAlphaNum 32 -}}
{{- end -}}
{{- end -}}
