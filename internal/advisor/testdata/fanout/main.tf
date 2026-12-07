variable "subnet_cidrs" {
  type = list(string)
}

# Stateless fan-out: a renumber is cheap but still churns the plan.
resource "aws_subnet" "public" {
  count  = length(var.subnet_cidrs)
  vpc_id = var.vpc_id
}
