# Optional: continuous replication of the database to S3 (docs/deployment.md, "Litestream"). Off
# unless TF_VAR_litestream=true in .env; off, none of this exists and the sidecar doesn't run.
locals {
  litestream = var.litestream ? 1 : 0
}

provider "aws" {
  region = "us-west-2"
}

data "aws_caller_identity" "self" {
  count = local.litestream
}

# The Litestream replica. Litestream keeps 30 days itself (deploy/litestream.yml).
resource "aws_s3_bucket" "litestream" {
  count = local.litestream

  bucket = "${local.app}-litestream-${data.aws_caller_identity.self[0].account_id}"
}

resource "aws_s3_bucket_public_access_block" "litestream" {
  count = local.litestream

  bucket                  = aws_s3_bucket.litestream[0].id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "litestream" {
  count = local.litestream

  bucket = aws_s3_bucket.litestream[0].id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

# Safety net: with versioning, a file Litestream (or a leaked key) deletes stays recoverable
# for 30 days. Current objects are never expired here; Litestream's retention owns those.
resource "aws_s3_bucket_versioning" "litestream" {
  count = local.litestream

  bucket = aws_s3_bucket.litestream[0].id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "litestream" {
  count = local.litestream

  bucket     = aws_s3_bucket.litestream[0].id
  depends_on = [aws_s3_bucket_versioning.litestream]
  rule {
    id     = "safety-net"
    status = "Enabled"
    filter {}
    noncurrent_version_expiration {
      noncurrent_days = 30
    }
    expiration {
      expired_object_delete_marker = true
    }
    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }
}

# Litestream's credentials: this bucket only.
resource "aws_iam_user" "litestream" {
  count = local.litestream

  name = "${local.app}-litestream"
}

data "aws_iam_policy_document" "litestream" {
  count = local.litestream

  statement {
    actions   = ["s3:ListBucket", "s3:GetBucketLocation"]
    resources = [aws_s3_bucket.litestream[0].arn]
  }
  statement {
    actions   = ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"]
    resources = ["${aws_s3_bucket.litestream[0].arn}/*"]
  }
}

resource "aws_iam_user_policy" "litestream" {
  count = local.litestream

  name   = "${local.app}-litestream-bucket"
  user   = aws_iam_user.litestream[0].name
  policy = data.aws_iam_policy_document.litestream[0].json
}

resource "aws_iam_access_key" "litestream" {
  count = local.litestream

  user = aws_iam_user.litestream[0].name
}

# infra/deploy puts these in the stack's env file, and starts the sidecar, only when this is true.
output "litestream" {
  value = var.litestream
}

output "litestream_bucket" {
  value = one(aws_s3_bucket.litestream[*].bucket)
}

output "litestream_access_key_id" {
  value = one(aws_iam_access_key.litestream[*].id)
}

output "litestream_secret_access_key" {
  value     = one(aws_iam_access_key.litestream[*].secret)
  sensitive = true
}
