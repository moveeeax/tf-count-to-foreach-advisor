// A small module that looks fine in review and is a landmine in production:
// three count uses, only one of which is a legitimate toggle.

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

// Toggle: fine as-is. count.index is pinned at 0.
resource "aws_flow_log" "vpc" {
  count          = var.flow_logs_enabled ? 1 : 0
  vpc_id         = var.vpc_id
  traffic_type   = "REJECT"
  log_destination = var.log_bucket_arn
}

// Stateless fan-out: drop the middle CIDR and the last two subnets are
// destroyed and recreated for no reason.
resource "aws_subnet" "private" {
  count             = length(var.subnet_cidrs)
  vpc_id            = var.vpc_id
  cidr_block        = var.subnet_cidrs[count.index]
  availability_zone = element(var.azs, count.index)
}

// Stateful fan-out: the same mistake, except now it deletes a database.
resource "aws_db_instance" "shard" {
  count             = length(var.shard_names)
  identifier        = "${var.shard_names[count.index]}-db"
  instance_class    = "db.t4g.micro"
  allocated_storage = 20
  engine            = "postgres"
}
