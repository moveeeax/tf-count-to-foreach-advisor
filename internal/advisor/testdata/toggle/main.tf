variable "enabled" {
  type    = bool
  default = true
}

variable "create_bucket" {
  type    = bool
  default = false
}

# A bool-to-int toggle is the one honest use of count. for_each would be worse.
resource "aws_cloudwatch_log_group" "audit" {
  count             = var.enabled ? 1 : 0
  name              = "/aws/audit"
  retention_in_days = 30
}

resource "aws_s3_bucket" "artifacts" {
  count  = var.create_bucket ? 1 : 0
  bucket = "artifacts"

  # count.index is pinned at 0 here, so this is not positional coupling.
  tags = {
    Name = var.bucket_names[count.index]
  }
}

resource "aws_iam_role" "never" {
  count = 0
  name  = "never"
}
