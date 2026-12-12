# One sandbox environment: the namespace with the restricted Pod Security profile and every Secret the
# workloads in infra/k8s/metras.yaml reference. Secret values are read from files generated at setup time
# outside Git; Terraform state therefore contains them, so keep state local and private (see README).
provider "kubernetes" {
  config_path    = var.kubeconfig_path
  config_context = var.kube_context
}

locals {
  services = {
    identity     = "identity"
    ml           = "ml"
    url_intel    = "url-intel"
    threat_intel = "threat-intel"
    analysis     = "analysis"
    compliance   = "compliance"
    integrations = "integrations"
    gateway      = "gateway"
  }
}

resource "kubernetes_namespace_v1" "sandbox" {
  metadata {
    name = var.namespace
    labels = {
      "pod-security.kubernetes.io/enforce"         = "restricted"
      "pod-security.kubernetes.io/enforce-version" = "latest"
    }
  }
}

resource "kubernetes_secret_v1" "service_env" {
  for_each = local.services
  metadata {
    name      = "${each.value}-env"
    namespace = kubernetes_namespace_v1.sandbox.metadata[0].name
  }
  data = {
    # The compose file trusts the compose edge network; in the cluster the gateway trusts the pod range instead.
    service_env = each.key == "gateway" ? replace(file("${var.secrets_dir}/${each.key}.env"),
    "/MTR_TRUSTED_PROXIES=.*/", "MTR_TRUSTED_PROXIES=${jsonencode([var.pod_cidr])}") : file("${var.secrets_dir}/${each.key}.env")
  }
}

resource "kubernetes_secret_v1" "deploy_cfg" {
  metadata {
    name      = "deploy-cfg"
    namespace = kubernetes_namespace_v1.sandbox.metadata[0].name
  }
  data = {
    "cfg.json" = file("${var.secrets_dir}/cfg.json")
  }
}

resource "kubernetes_secret_v1" "db_auth" {
  metadata {
    name      = "db-auth"
    namespace = kubernetes_namespace_v1.sandbox.metadata[0].name
  }
  data = {
    superuser = file("${var.secrets_dir}/db_superuser")
    password  = file("${var.secrets_dir}/db_password")
  }
}

resource "kubernetes_secret_v1" "cache_conf" {
  metadata {
    name      = "cache-conf"
    namespace = kubernetes_namespace_v1.sandbox.metadata[0].name
  }
  data = {
    "cache.conf" = file("${var.secrets_dir}/cache.conf")
  }
}

resource "kubernetes_secret_v1" "mail_tls" {
  metadata {
    name      = "mail-tls"
    namespace = kubernetes_namespace_v1.sandbox.metadata[0].name
  }
  data = {
    "ca.pem"   = file("${var.secrets_dir}/mail_ca.pem")
    "cert.pem" = file("${var.secrets_dir}/mail_cert.pem")
    "key.pem"  = file("${var.secrets_dir}/mail_key.pem")
  }
}

resource "kubernetes_secret_v1" "edge_tls" {
  metadata {
    name      = "edge-tls"
    namespace = kubernetes_namespace_v1.sandbox.metadata[0].name
  }
  data = {
    "cert.pem" = file("${var.secrets_dir}/edge_cert.pem")
    "key.pem"  = file("${var.secrets_dir}/edge_key.pem")
  }
}
