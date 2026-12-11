output "namespace" {
  value = kubernetes_namespace_v1.sandbox.metadata[0].name
}

output "secret_names" {
  value = concat(
    [for s in kubernetes_secret_v1.service_env : s.metadata[0].name],
    ["deploy-cfg", "db-auth", "cache-conf", "mail-tls"],
  )
}
