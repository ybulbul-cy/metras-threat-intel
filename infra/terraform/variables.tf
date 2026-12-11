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
