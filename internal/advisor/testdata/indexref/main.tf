variable "names" {
  type = list(string)
}

variable "azs" {
  type = list(string)
}

# Two lists coupled by position: reorder either one and the instances
# silently swap identities.
resource "aws_instance" "web" {
  count             = var.instance_count
  availability_zone = element(var.azs, count.index)

  tags = {
    Name = var.names[count.index]
  }
}
