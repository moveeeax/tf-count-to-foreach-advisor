variable "subnet_cidrs" {
  type = list(string)
}

# Already migrated: stable keys, no count anywhere.
resource "aws_subnet" "private" {
  for_each = toset(var.subnet_cidrs)

  vpc_id     = var.vpc_id
  cidr_block = each.value
}
