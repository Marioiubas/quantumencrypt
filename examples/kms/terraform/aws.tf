# AWS KMS keys of a simulated bank. Fixture for workstream 07-04; nothing
# here is applied anywhere.

resource "aws_kms_key" "statements" {
  description         = "Customer statement archive"
  enable_key_rotation = true
  # key_spec unset: the provider default, SYMMETRIC_DEFAULT (AES-256-GCM).
}

resource "aws_kms_key" "payment_signing" {
  description              = "Signs outbound payment instructions"
  customer_master_key_spec = "RSA_3072"
  key_usage                = "SIGN_VERIFY"
  policy = jsonencode({
    Statement = [{ Sid = "AEGISQ-FAKE-POLICY-SID", Effect = "Allow" }]
  })
  tags = {
    owner = "AEGISQ-FAKE-TAG-VALUE"
  }
}

resource "aws_kms_key" "partner_key_agreement" {
  key_spec  = "ECC_NIST_P256"
  key_usage = "KEY_AGREEMENT"
}

resource "aws_kms_key" "pq_signing" {
  key_spec  = "ML_DSA_65"
  key_usage = "SIGN_VERIFY"
}

resource "aws_kms_key" "from_variable" {
  key_spec = var.kms_key_spec
}

# Not keys: no finding.
resource "aws_s3_bucket" "archive" {
  bucket = "AEGISQ-FAKE-BUCKET-NAME"
}

data "aws_kms_key" "existing" {
  key_id = "alias/AEGISQ-FAKE-ALIAS"
}

# resource "aws_kms_key" "commented_out" { key_spec = "RSA_2048" }
