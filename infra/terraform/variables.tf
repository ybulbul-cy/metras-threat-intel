variable "kubeconfig_path" {
  description = "Path to the kubeconfig of the sandbox cluster. Credentials stay in that file, never in Git."
  type        = string
}

variable "kube_context" {
  description = "Context in the kubeconfig to use."
  type        = string
}

variable "secrets_dir" {
  description = "Directory written by infra/compose/setup.py (git-ignored, files 0400/0600)."
  type        = string
  default     = "../compose/.secrets"
}

variable "namespace" {
  description = "Namespace that infra/k8s/metras.yaml deploys into."
  type        = string
  default     = "metras"
}

variable "pod_cidr" {
  description = "The cluster's pod address range. The gateway reads X-Forwarded-For only from peers inside it; NetworkPolicy lets only web and tls-edge reach the gateway, so only they can set it."
  type        = string
  default     = "10.244.0.0/16"

  validation {
    condition     = can(cidrhost(var.pod_cidr, 0))
    error_message = "pod_cidr must be a CIDR range such as 10.244.0.0/16."
  }
}
