# Azure Key Vault keys of a simulated bank. Fixture for workstream 07-04.

resource "azurerm_key_vault_key" "backup_wrap" {
  name         = "backup-wrap"
  key_vault_id = azurerm_key_vault.bank.id
  key_type     = "RSA-HSM"
  key_size     = 2048
  key_opts     = ["unwrapKey", "wrapKey"]
}

resource "azurerm_key_vault_key" "api_tokens" {
  name         = "api-tokens"
  key_vault_id = azurerm_key_vault.bank.id
  key_type     = "EC"
  curve        = "P-384"
  key_opts     = ["sign", "verify"]

  tags = {
    secret = "AEGISQ-FAKE-AZURE-TAG"
  }
}
