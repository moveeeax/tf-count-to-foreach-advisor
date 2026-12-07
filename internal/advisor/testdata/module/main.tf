variable "tenants" {
  type = list(string)
}

# The whole address space inside the module is keyed by position.
module "tenant" {
  source = "./modules/tenant"

  count       = length(var.tenants)
  tenant_name = var.tenants[count.index]
}
