// The same module after the migration the advisor recommends: the toggle keeps
// count, the fan-outs are keyed by value, and a removal is one destroy.

variable "subnet_cidrs" {
  type    = list(string)
  default = ["10.0.1.0/24", "10.0.2.0/24", "10.0.3.0/24"]
}

variable "shard_names" {
  type    = list(string)
  default = ["orders", "billing"]
}

variable "flow_logs_enabled" {
  type    = bool
  default = true
}

resource "aws_flow_log" "vpc" {
  count           = var.flow_logs_enabled ? 1 : 0
  vpc_id          = var.vpc_id
  traffic_type    = "REJECT"
  log_destination = var.log_bucket_arn
}

resource "aws_subnet" "private" {
  for_each = toset(var.subnet_cidrs)

  vpc_id            = var.vpc_id
  cidr_block        = each.value
  availability_zone = var.az_by_cidr[each.value]
}

resource "aws_db_instance" "shard" {
  for_each = toset(var.shard_names)

  identifier        = "${each.value}-db"
  instance_class    = "db.t4g.micro"
  allocated_storage = 20
  engine            = "postgres"
}
