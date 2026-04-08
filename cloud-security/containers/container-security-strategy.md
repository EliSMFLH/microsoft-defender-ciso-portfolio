# Container Security Strategy

## Purpose

This document defines the container security strategy using Microsoft Defender for Containers, covering the full lifecycle from build to runtime across AKS, EKS, and GKE environments.

## Container Security Lifecycle

```
┌─────────┐    ┌──────────┐    ┌──────────┐    ┌──────────┐
│  BUILD   │───▶│ REGISTRY │───▶│  DEPLOY  │───▶│ RUNTIME  │
│          │    │          │    │          │    │          │
│ IaC Scan │    │ Image    │    │ Admission│    │ Behavior │
│ Secret   │    │ Vuln Scan│    │ Control  │    │ Monitoring│
│ Detection│    │ Malware  │    │ Policy   │    │ Network  │
│ Dockerfile   │ Scan     │    │ Enforce  │    │ Policies │
│ Linting  │    │ Signing  │    │          │    │ Anomaly  │
│          │    │          │    │          │    │ Detection│
└─────────┘    └──────────┘    └──────────┘    └──────────┘
     │               │               │               │
     └───────────────┴───────────────┴───────────────┘
                            │
                 Defender for Containers
                 (Unified Visibility)
```

## Build Phase Security

### Image Scanning in CI/CD

**Defender for DevOps** scans container images during the build pipeline:

- Vulnerability scanning of base images and packages
- Secret detection in Dockerfiles and image layers
- Dockerfile best practice validation
- License compliance checking

**Pipeline Integration**:
```yaml
# Azure DevOps Pipeline Example
- task: MicrosoftSecurityDevOps@1
  displayName: 'Defender for DevOps - Container Scan'
  inputs:
    categories: 'containers'
    break: true  # Fail build on critical findings
```

### Image Hardening Standards

| Standard | Requirement |
|---|---|
| Base images | Use Microsoft-published or verified base images only |
| Image size | Minimize attack surface — use distroless or alpine variants |
| Root user | Containers must not run as root (UID 0) |
| Secrets | No hardcoded secrets, tokens, or passwords in image layers |
| Package updates | Base image must be rebuilt weekly with latest security patches |
| Image signing | All production images must be signed (Notary v2 / Cosign) |
| Tag policy | Use image digest (SHA) in production, never `latest` tag |

## Registry Phase Security

### Azure Container Registry (ACR) Configuration

| Setting | Value | Rationale |
|---|---|---|
| SKU | Premium | Required for content trust, geo-replication, private endpoint |
| Public access | Disabled | Registry accessible only via private endpoint |
| Admin account | Disabled | Use Entra ID RBAC for authentication |
| Content trust | Enabled | Enforce signed images only |
| Quarantine | Enabled | New images quarantined until scan completes |
| Retention policy | 90 days for untagged manifests | Prevent registry bloat |
| Geo-replication | Enabled (DR region) | Business continuity |

### Continuous Scanning

Defender for Containers continuously scans images in the registry:
- New images scanned within minutes of push
- Existing images rescanned when new CVEs are published
- Results visible in Defender for Cloud recommendations
- Critical findings block deployment via admission control

## Deploy Phase Security

### Kubernetes Admission Control

**Azure Policy for AKS** enforces security standards at deployment time:

| Policy | Effect | Description |
|---|---|---|
| Containers should not run as root | Deny | Prevents privileged container execution |
| Container images should only be from trusted registries | Deny | Only allow images from approved ACR |
| Pods should use approved host paths only | Deny | Prevent hostPath volume abuse |
| Containers should not use privilege escalation | Deny | Block allowPrivilegeEscalation=true |
| Pods should use approved seccomp profiles | Audit | Runtime syscall filtering |
| Services should use internal load balancers | Audit | Prevent accidental public exposure |
| Pod resource limits should be set | Deny | Prevent resource exhaustion |
| Network policies should be defined | Audit | Enforce micro-segmentation |

### Deployment Standards

```yaml
# Pod Security Standards (Restricted Profile)
apiVersion: v1
kind: Pod
metadata:
  name: example
spec:
  securityContext:
    runAsNonRoot: true
    seccompProfile:
      type: RuntimeDefault
  containers:
  - name: app
    securityContext:
      allowPrivilegeEscalation: false
      capabilities:
        drop: ["ALL"]
      readOnlyRootFilesystem: true
    resources:
      limits:
        cpu: "500m"
        memory: "256Mi"
      requests:
        cpu: "100m"
        memory: "128Mi"
```

## Runtime Phase Security

### Defender for Containers Runtime Protection

**Capabilities**:
- **Behavioral monitoring**: Detects anomalous container behavior (crypto mining, reverse shells, suspicious process execution)
- **Network anomaly detection**: Identifies unusual network patterns (C2 communication, lateral movement)
- **File integrity monitoring**: Detects unexpected filesystem changes in running containers
- **Kubernetes audit log analysis**: Monitors API server activity for suspicious operations

### Runtime Alert Examples

| Alert | Severity | Description |
|---|---|---|
| Digital currency mining container detected | High | Container running crypto mining processes |
| Anomalous pod deployed | Medium | Pod deployed with unusual configuration |
| Container with suspicious mount | High | Container mounting sensitive host paths |
| Exec into container detected | Medium | Interactive shell opened in running container |
| Privileged container detected | High | Container running with elevated privileges |
| Known malicious IP communication | High | Container communicating with threat-intel flagged IP |

### Runtime Monitoring KQL Query
```kql
// Kubernetes security alerts from Defender for Containers
SecurityAlert
| where TimeGenerated > ago(7d)
| where ProductName == "Azure Security Center"
| where AlertType startswith "K8S" or AlertType startswith "AKS"
| project
    TimeGenerated,
    AlertName,
    Severity = AlertSeverity,
    Description,
    Entities,
    RemediationSteps
| sort by TimeGenerated desc
```

## Network Security

### Kubernetes Network Policies

Implement default-deny network policies and explicitly allow required traffic:

```yaml
# Default deny all ingress and egress
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-all
  namespace: production
spec:
  podSelector: {}
  policyTypes:
  - Ingress
  - Egress
```

### Service Mesh Considerations

For mTLS between services, evaluate:
- **Istio**: Full-featured service mesh with mTLS, traffic management, observability
- **Linkerd**: Lightweight, focused on simplicity and mTLS
- Both integrate with Defender for Containers for visibility

## Incident Response for Container Threats

1. **Detect**: Defender for Containers runtime alert triggers
2. **Triage**: Identify affected pod, node, namespace, and workload
3. **Contain**: Scale deployment to 0 replicas or cordon the node
4. **Investigate**: Examine container logs, Kubernetes audit logs, network connections
5. **Eradicate**: Rebuild container image from clean base, patch vulnerability
6. **Recover**: Redeploy with fixed image, verify network policies

## Metrics

| Metric | Target | Source |
|---|---|---|
| Image scan coverage | 100% of production images | Defender for Containers |
| Critical image vulnerabilities | 0 in production | ACR scan results |
| Pods running as root | 0 in production | Azure Policy compliance |
| Network policies defined | 100% of namespaces | AKS audit |
| Mean time to patch critical image CVE | < 48 hours | Deployment pipeline logs |
