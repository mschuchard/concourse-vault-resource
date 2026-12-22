package vault

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	vault "github.com/hashicorp/vault/api"

	"github.com/mschuchard/concourse-vault-resource/concourse"
	"github.com/mschuchard/concourse-vault-resource/testutil"
)

// test secret generate credential
func TestGenerateCredentials(test *testing.T) {
	// mimic vault credential endpoints and record the most recent request
	var method, path string
	var body map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		method, path, body = request.Method, request.URL.Path, nil
		json.NewDecoder(request.Body).Decode(&body)
		writer.Write([]byte(`{"lease_duration":60,"data":{"key":"value"}}`))
	}))
	defer server.Close()
	client, err := vault.NewClient(&vault.Config{Address: server.URL})
	if err != nil {
		test.Fatal(err)
	}

	sshSecret, err := NewVaultSecret("ssh", "", "role", concourse.CredentialParams{})
	if err != nil {
		test.Fatal(err)
	}
	if _, _, err = sshSecret.generateCredentials(client); err == nil || err.Error() != "empty ssh ip" {
		test.Errorf("expected error: empty ssh ip, actual: %v", err)
	}
	sshSecret, err = NewVaultSecret("ssh", "", "role", concourse.CredentialParams{IP: "10.0.0.1", Username: "admin"})
	if err != nil {
		test.Fatal(err)
	}
	if _, _, err = sshSecret.generateCredentials(client); err != nil {
		test.Fatal(err)
	}
	if method != http.MethodPut || path != "/v1/ssh/creds/role" || body["ip"] != "10.0.0.1" || body["username"] != "admin" {
		test.Errorf("unexpected ssh request: %s %s %v", method, path, body)
	}

	kubeSecret, err := NewVaultSecret("kubernetes", "", "role", concourse.CredentialParams{})
	if err != nil {
		test.Fatal(err)
	}
	if _, _, err = kubeSecret.generateCredentials(client); err == nil || err.Error() != "empty kubernetes namespace" {
		test.Errorf("expected error: empty kubernetes namespace, actual: %v", err)
	}
	kubeSecret, err = NewVaultSecret("kubernetes", "", "role", concourse.CredentialParams{KubernetesNamespace: "apps"})
	if err != nil {
		test.Fatal(err)
	}
	if _, _, err = kubeSecret.generateCredentials(client); err != nil {
		test.Fatal(err)
	}
	if method != http.MethodPut || path != "/v1/kubernetes/creds/role" || body["kubernetes_namespace"] != "apps" {
		test.Errorf("unexpected kubernetes request: %s %s %v", method, path, body)
	}

	databaseSecret, err := NewVaultSecret("database", "", "role", concourse.CredentialParams{})
	if err != nil {
		test.Fatal(err)
	}
	if _, _, err = databaseSecret.generateCredentials(client); err != nil {
		test.Fatal(err)
	}
	if method != http.MethodGet || path != "/v1/database/creds/role" {
		test.Errorf("unexpected database request: %s %s", method, path)
	}
}

// test secret key value secret
func TestRetrieveKVSecret(test *testing.T) {
	kv1VaultSecret, err := NewVaultSecret("kv1", "", testutil.KVPath, concourse.CredentialParams{})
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

	kv2VaultSecret, err := NewVaultSecret("kv2", testutil.KV2Mount, testutil.KVPath, concourse.CredentialParams{})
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
	kv1VaultSecret, err := NewVaultSecret("kv1", "", testutil.KVPath, concourse.CredentialParams{})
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
	kv2VaultSecret, err := NewVaultSecret("kv2", "", testutil.KVPath, concourse.CredentialParams{})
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
