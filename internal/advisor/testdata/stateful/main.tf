variable "shard_names" {
  type = list(string)
}

# Same pattern as the stateless fixture, but a renumber here deletes a database.
resource "aws_db_instance" "shard" {
  count          = length(var.shard_names)
  identifier     = var.shard_names[count.index]
  instance_class = "db.t4g.micro"
}
