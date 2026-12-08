resource "aws_kms_key" "k" {
  key_spec = "RSA_2048
  policy = <<EOT
