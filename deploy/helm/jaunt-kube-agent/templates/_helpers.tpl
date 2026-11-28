{{- define "jaunt-kube-agent.fullname" -}}
{{- if contains .Chart.Name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "jaunt-kube-agent.selectorLabels" -}}
app.kubernetes.io/name: {{ .Chart.Name }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "jaunt-kube-agent.labels" -}}
{{ include "jaunt-kube-agent.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end -}}

{{- define "jaunt-kube-agent.stateSecret" -}}
jaunt-agent-state
{{- end -}}

{{- define "jaunt-kube-agent.joinTokenSecret" -}}
{{- if .Values.joinToken.existingSecret -}}
{{- .Values.joinToken.existingSecret -}}
{{- else -}}
{{- printf "%s-join-token" (include "jaunt-kube-agent.fullname" .) -}}
{{- end -}}
{{- end -}}

{{- define "jaunt-kube-agent.nodeName" -}}
{{- printf "kube-%s" .Values.cluster.name -}}
{{- end -}}

{{- define "jaunt-kube-agent.image" -}}
{{- $tag := .Values.image.tag | default .Chart.AppVersion -}}
{{- if hasPrefix "@" $tag -}}
{{- printf "%s%s" .Values.image.repository $tag -}}
{{- else if hasPrefix "sha256:" $tag -}}
{{- printf "%s@%s" .Values.image.repository $tag -}}
{{- else -}}
{{- printf "%s:%s" .Values.image.repository $tag -}}
{{- end -}}
{{- end -}}

{{- define "jaunt-kube-agent.validate" -}}
{{- $_ := required "server is required: the https origin of the Jaunt server, for example --set server=https://jaunt.example.org" .Values.server -}}
{{- $_ := required "caPin is required: the internal-ca line that `jauntd ca init` printed, sha256:<64 hex digits> (see Internal CA pin in docs/operations.md)" .Values.caPin -}}
{{- $_ := required "cluster.name is required: the name the cluster is announced under; the node is kube-<cluster.name>" .Values.cluster.name -}}
{{- if and .Values.joinToken.value .Values.joinToken.existingSecret -}}
{{- fail "joinToken.value and joinToken.existingSecret are both set: set only one of them (prefer joinToken.existingSecret)" -}}
{{- end -}}
{{- if has "system:masters" (.Values.impersonation.groupNames | default list) -}}
{{- fail "impersonation.groupNames must not hold system:masters: that group is cluster-admin without any binding" -}}
{{- end -}}
{{- if hasKey (.Values.cluster.labels | default dict) "name" -}}
{{- fail "cluster.labels must not hold the key name: policy matches it against the cluster name" -}}
{{- end -}}
{{- if .Values.networkPolicy.enabled -}}
{{- if not .Values.networkPolicy.egress.apiServer.cidrs -}}
{{- fail "networkPolicy.egress.apiServer.cidrs is required while networkPolicy.enabled is true: list the addresses of the API server endpoints (kubectl get endpointslices -n default -l kubernetes.io/service-name=kubernetes) and the ClusterIP of the kubernetes service as /32 CIDRs, or set networkPolicy.enabled=false" -}}
{{- end -}}
{{- if and (not .Values.networkPolicy.egress.jauntServer.cidrs) (not .Values.networkPolicy.egress.extra) -}}
{{- fail "networkPolicy.egress.jauntServer.cidrs is required while networkPolicy.enabled is true: list the addresses the Jaunt server name resolves to as CIDRs, or describe the way out in networkPolicy.egress.extra, or set networkPolicy.enabled=false" -}}
{{- end -}}
{{- end -}}
{{- end -}}
