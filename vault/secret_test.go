package vault

import (
	"testing"

	"github.com/mschuchard/concourse-vault-resource/concourse"
	"github.com/mschuchard/concourse-vault-resource/enum"
	"github.com/mschuchard/concourse-vault-resource/testutil"
)

// test secret constructor
func TestNewVaultSecret(test *testing.T) {
	dbVaultSecret, err := NewVaultSecret("database", "", testutil.KVPath, concourse.CredentialParams{})
	if err != nil {
		test.Error("db secret failed to construct")
		test.Error(err)
	}
	expectedVaultSecret := vaultSecret{
		engine:  enum.Database,
		mount:   "database",
		path:    testutil.KVPath,
		dynamic: true,
	}

	if *dbVaultSecret != expectedVaultSecret {
		test.Error("the database vault secret constructor returned unexpected values")
		test.Errorf("expected values: %v", expectedVaultSecret)
		test.Errorf("actual values: %v", *dbVaultSecret)
	}

	awsVaultSecret, err := NewVaultSecret("aws", "gcp", testutil.KVPath, concourse.CredentialParams{})
	if err != nil {
		test.Error("aws secret failed to construct")
		test.Error(err)
	}
	expectedVaultSecret = vaultSecret{
		engine:  enum.AWS,
		mount:   "gcp",
		path:    testutil.KVPath,
		dynamic: true,
	}

	if *awsVaultSecret != expectedVaultSecret {
		test.Error("the aws vault secret constructor returned unexpected values")
		test.Errorf("expected values: %v", expectedVaultSecret)
		test.Errorf("actual values: %v", *awsVaultSecret)
	}

	if _, err = NewVaultSecret("", "", "", concourse.CredentialParams{}); err == nil || err.Error() != "required param(s) missing" {
		test.Error("constructor did not return expected error for missing parameters")
		test.Errorf("expected: required param(s) missing, actual: %s", err)
	}

	if _, err = NewVaultSecret("foo", "bar", "baz", concourse.CredentialParams{}); err == nil || err.Error() != "invalid secretengine enum" {
		test.Error("constructor did not return expected error for invalid secrets engine")
		test.Errorf("expected: invalid secretengine enum, actual: %s", err)
	}
}

// test secret renew
func TestRenew(test *testing.T) {
	staticSecret := vaultSecret{dynamic: false}
	if _, err := staticSecret.Renew(testutil.VaultClient, ""); err == nil || err.Error() != "non-renewable secret" {
		test.Error("renew did not return expected error for non-dynamic secret")
		test.Errorf("expected: non-renewable secret, actual: %s", err)
	}

	dynamicSecret := vaultSecret{dynamic: true, mount: "mount", path: "path"}
	if _, err := dynamicSecret.Renew(testutil.VaultClient, ""); err == nil || err.Error() != "empty lease id" {
		test.Error("renew did not return expected error for failed secret renewal")
		test.Errorf("expected: empty lease id, actual: %s", err)
	}

	if _, err := dynamicSecret.Renew(testutil.VaultClient, "suffix"); err == nil || err.Error() != "failed to renew secret lease" {
		test.Error("renew did not return expected error for failed secret renewal")
		test.Errorf("expected: failed to renew secret lease, actual: %s", err)
	}
}
