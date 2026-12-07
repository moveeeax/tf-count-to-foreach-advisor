locals {
  regions = ["eu-central-1", "eu-west-1"]
}

# The list lives in a local, so the keys are still resolvable offline.
resource "aws_ebs_volume" "cache" {
  count             = length(local.regions)
  availability_zone = "${local.regions[count.index]}a"
  size              = 20
}
