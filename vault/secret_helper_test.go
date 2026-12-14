package vault

import (
	"testing"
	"time"

	vault "github.com/hashicorp/vault/api"

	"github.com/mschuchard/concourse-vault-resource/testutil"
)

// test secret generate credential
func TestGenerateCredentials(test *testing.T) {}

// test secret key value secret
func TestRetrieveKVSecret(test *testing.T) {
	kv1VaultSecret, err := NewVaultSecret("kv1", "", testutil.KVPath)
	if err != nil {
		test.Error("kv secret failed to construct")
		test.Error(err)
	}

	kv1Value, secretMetadata, err := kv1VaultSecret.retrieveKVSecret(testutil.VaultClient, "")

	if err != nil {
		test.Error("kv1 secret retrieval failed")
		test.Error(err)
	}
	if secretMetadata == (Metadata{}) {
		test.Error("the kv1 secret retrieval returned empty metadata")
	}
	if secretMetadata.Version != "0" {
		test.Errorf("the kv1 secret retrieval returned non-zero version: %s", secretMetadata.Version)
	}
	if kv1Value[testutil.KVKey] != testutil.KVValue {
		test.Error("the retrieved kv1 secret value was incorrect")
		test.Errorf("secret map value: %v", kv1Value)
	}

	kv2VaultSecret, err := NewVaultSecret("kv2", testutil.KV2Mount, testutil.KVPath)
	if err != nil {
		test.Error("kv secret failed to construct")
		test.Error(err)
	}

	kv2Value, secretMetadata, err := kv2VaultSecret.retrieveKVSecret(testutil.VaultClient, "")

	if err != nil {
		test.Error("kv2 secret retrieval failed")
		test.Error(err)
	}
	if secretMetadata == (Metadata{}) {
		test.Error("the kv2 secret retrieval returned empty metadata")
	}
	if secretMetadata.Version == "0" {
		test.Errorf("the kv2 secret retrieval returned an invalid version: %s", secretMetadata.Version)
	}
	if kv2Value[testutil.KVKey] != testutil.KVValue {
		test.Error("the retrieved kv2 secret value was incorrect")
		test.Errorf("secret map value: %v", kv2Value)
	}
}

// test populate kv1 secret
func TestPopulateKV1Secret(test *testing.T) {
	kv1VaultSecret, err := NewVaultSecret("kv1", "", testutil.KVPath)
	if err != nil {
		test.Error("kv secret failed to construct")
		test.Error(err)
	}

	secretMetadata, err := kv1VaultSecret.populateKV1Secret(
		testutil.VaultClient,
		map[string]interface{}{testutil.KVKey: testutil.KVValue},
	)
	if err != nil {
		test.Error("the kv1 secret was not successfully put")
		test.Error(err)
	}
	if secretMetadata == (Metadata{}) {
		test.Error("the kv1 secret put returned empty metadata")
	}
	if secretMetadata.Version != "0" {
		test.Errorf("the kv1 secret put returned non-zero version: %s", secretMetadata.Version)
	}
}

// test populate kv2 secret
func TestPopulateKV2Secret(test *testing.T) {
	kv2VaultSecret, err := NewVaultSecret("kv2", "", testutil.KVPath)
	if err != nil {
		test.Error("kv secret failed to construct")
		test.Error(err)
	}

	secretMetadata, err := kv2VaultSecret.populateKV2Secret(
		testutil.VaultClient,
		map[string]interface{}{testutil.KVKey: testutil.KVValue},
		false,
	)
	if err != nil {
		test.Error("the kv2 secret was not successfully put")
		test.Error(err)
	}
	if secretMetadata == (Metadata{}) {
		test.Error("the kv2 secret put returned empty metadata")
	}
	if secretMetadata.Version == "0" {
		test.Errorf("the kv2 secret put returned an invalid version: %s", secretMetadata.Version)
	}
	secretMetadata, err = kv2VaultSecret.populateKV2Secret(
		testutil.VaultClient,
		map[string]interface{}{"other_password": "ultrasecret"},
		true,
	)
	if err != nil {
		test.Error("the kv2 secret was not successfully patched")
		test.Error(err)
	}
	if secretMetadata == (Metadata{}) {
		test.Error("the kv2 secret patch returned empty metadata")
	}
	if secretMetadata.Version == "0" {
		test.Errorf("the kv2 secret patch returned an invalid version: %s", secretMetadata.Version)
	}
}

// test raw secret to metadata
func TestRawSecretToMetadata(test *testing.T) {
	rawSecret := &vault.Secret{
		LeaseID:       "abcdefg12345",
		LeaseDuration: 65535,
		Renewable:     false,
	}

	duration, _ := time.ParseDuration("65535s")
	metadata, err := rawSecretToMetadata(rawSecret)
	if err != nil {
		test.Error("the raw secret to metadata conversion errored unexpectedly")
		test.Error(err)
	}

	expectedMetadata := Metadata{LeaseID: rawSecret.LeaseID, LeaseDuration: duration, Renewable: false, Version: "0"}
	if metadata != expectedMetadata {
		test.Error("the converted metadata returned unexpected values")
		test.Errorf("expected values: %v", expectedMetadata)
		test.Errorf("actual values: %v", metadata)
	}
}
