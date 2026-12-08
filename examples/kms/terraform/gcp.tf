# Google Cloud KMS keys of a simulated bank. Fixture for workstream 07-04.

resource "google_kms_key_ring" "bank" {
  name     = "bank"
  location = "europe-west2"
}

resource "google_kms_crypto_key" "ledger" {
  name            = "ledger"
  key_ring        = google_kms_key_ring.bank.id
  rotation_period = "7776000s"
  # purpose and version_template unset: GOOGLE_SYMMETRIC_ENCRYPTION.
}

resource "google_kms_crypto_key" "card_tokens" {
  name     = "card-tokens"
  key_ring = google_kms_key_ring.bank.id
  purpose  = "ASYMMETRIC_SIGN"

  version_template {
    algorithm        = "EC_SIGN_P256_SHA256"
    protection_level = "HSM"
  }

  labels = {
    secret = "AEGISQ-FAKE-LABEL-VALUE"
  }
}

resource "google_kms_crypto_key" "key_transport" {
  name     = "key-transport"
  key_ring = google_kms_key_ring.bank.id
  purpose  = "ASYMMETRIC_DECRYPT"

  version_template {
    algorithm = "RSA_DECRYPT_OAEP_2048_SHA256"
  }
}
