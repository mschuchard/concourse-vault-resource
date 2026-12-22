# Concourse Vault Resource

A [concourse-ci](https://concourse-ci.org) resource for interacting with secrets via [Vault](https://www.vaultproject.io).

This resource's container image is currently hosted at [matthewschuchard/concourse-vault-resource](https://hub.docker.com/repository/docker/matthewschuchard/concourse-vault-resource) for usage within Concourse.

This repository and project is based on the work performed for [MITODL](https://github.com/mitodl/concourse-vault-resource), and now serves as an upstream for the project hosted within that organization. Accordingly it maintains the BSD-3 license with copyright notice.

## Behavior

### `source`: designates the Vault server and authentication engine information

**parameters**
- `auth_engine`: _required_ The authentication engine for use with Vault. Allowed values are `approle`, `aws`, `azure`, `kubernetes`, or `token`. The Azure engine requires the Concourse worker to be running on Azure infrastructure with a managed identity attached and network access to IMDS.

- `address`: _optional_ The address for the Vault server in format of `URL:PORT`. default: `http://127.0.0.1:8200`

- `auth_mount`: _optional_ The mount path for the authentication engine. Parameter is ignored if the authentication engine is `token`. default: same value as `auth_engine`

- `vault_role`: _required/optional_ (only optional for `aws` authentication engine) The Vault role for the authentication login to Vault. Parameter is ignored if the authentication engine is `token`. Note that this is indeed also equivalent to the Vault `role_id` when using the `approle` method. Relying on any of the default values for this parameter is generally not recommended or even not allowed, unless utilizing AWS IAM instance roles where Concourse agents exist. defaults:
- - aws: Vault role in utilized AWS authentication engine with the same name as the current utilized AWS IAM principal (role or user)

- `secret_id`: _optional_ The secret id for the `approle` push authenticaion method. Parameter is ignored if the authentication engine is anything other than `approle`. default: empty string

- `wrap_token`: _optional_ The wrap token for the `approle` pull authentication method whereby Vault unwraps this to produce the `secret_id` instead. Parameter is ignored if the authentication engine is anything other than `approle`. default: empty string

- `azure_resource`: _optional_ The Azure resource URL for the `azure` authentication method. Parameter is ignored if the authentication engine is anything other than `azure`. This is mostly necessary for non-default Azure clouds (e.g. gov and china). default: empty string

- `token`: _optional_ The token for the token authentication engine. Required if `auth_engine` parameter is `token`. default: empty string

- `insecure`: _optional_ Whether to utilize an insecure connection with Vault (e.g. no HTTP or HTTPS with self-signed cert). default: `false`

- `namespace`: _optional_ The target namespace for configuring the Vault client when interfacing with the Vault server (Enterprise only). default: empty string

- `secret`: _optional_ Required for `check` step if user intent is automatically renewing a dynamic secret/credential (this occurs when a non-KV secret is input for this value), and/or specifying an exact version of a KV2 secret (otherwise latest; see below `version` subsection). **Automatic renewal of dynamic secrets is a beta feature.** KV1 secrets are ignored due to lack of versioning support in Vault.  Mutually exclusive with `params` for `in` step, but one of the two must be specified ("exclusive or" conditional). Note this value is ignored during `out` as it is not possible for it to have any effect with that step's functionality. The following YAML schema is required for the secret specification. default: `nil`

```yaml
secret:
  engine: <secret engine> # supported values: database, aws, azure, consul, kubernetes, nomad, rabbitmq, ssh, terraform, kv1, kv2
  mount: <secret mount path>
  path: <secret path>
  # this is ignored for non-dynamic secrets
  lease_id: <dynamic secret lease id> # only the final segment of the full lease id
  ip: <remote host ip> # ssh only (required)
  username: <remote host username> # ssh only (optional)
  kubernetes_namespace: <namespace> # kubernetes only (required)
```

### `version`: designates the specific version of a secret

NOTES:
- The KV1 secret engine does not support versioning.
- The KV2 secret engine currently returns the latest version of a secret if version is input as `"0"`, but this behavior may be subject to changes in the Vault API, and no version should be specified if the latest is desired.
- The `version` input is ignored for `in` with `params` as it is associated with a single secret path, and therefore only functions when peered with `source` for `check` or `in`.

**parameters**
- `version`: _optional_ The following YAML schema is required for the version specification. default: `nil`

```yaml
version:
  version: <version>
```

Note that the response `version` schema for the `in` and `out` steps is different because multiple secrets can be specified, and for those steps' responses `version` is descriptive rather than functional. Therefore the version information displayed in Concourse for those steps appears like:

```yaml
version:
  <mount>-<path>: <version>
```

### `check`: returns secret versions between input version and retrieved version sequentially and inclusive AND renews dynamic secrets

NOTE: currently the KV1 secrets engine is unsupported due to lack of versioning
NOTE: if the specified secret is dynamic, then the input version is ignored because the comparison is between the current time and the secret expiration time

This step has no parameters, and utilizes the `source` and `version` values for functionality. It also executes automatically during resource instantiation.

Example output for a KV2 secret with Concourse input version `1` and retrieved Vault version `3`:

```json
[{"version":"1"},{"version":"2"},{"version":"3"}]
```

### `in`: interacts with the supported Vault secrets engines to retrieve and generate secrets

**parameters**

- `<secret_mount path>`: _required/optional_ Mutually exclusive with `source.secret`, but one of the two must be specified. One or more map/hash/dictionary of the following YAML schema for specifying the secrets to retrieve or generate. If a version of a KV2 secret other than the latest is desired, then the `source.secret` must be used instead.

```yaml
<secret_mount_path>:
  paths:
  - <path/to/secret>
  - <path/to/other_secret>
  engine: <secret engine> # supported values: database, aws, azure, consul, kubernetes, nomad, rabbitmq, ssh, terraform, kv1, kv2
  ip: <remote host ip> # ssh only (required)
  username: <remote host username> # ssh only (optional)
  kubernetes_namespace: <namespace> # kubernetes only (required)
```

**usage**

The retrieved secrets and their associated values are written/appended as JSON formatted strings to a file located at `/opt/resource/vault.json` for subsequent loading and parsing in the pipeline with the following schema:

```yaml
---
<MOUNT>-<PATH>: <SECRET VALUES>
```

```json
{ "<MOUNT>-<PATH>": <SECRET VALUES> }
```

Examples:

```yaml
---
secret-foo/bar:
  password: supersecret
  other_password: ultrasecret
database-readonly:
  username: my_user
  password: my_password
```

```json
{
  "secret-foo/bar": {
    "password": "supersecret",
    "other_password": "ultrasecret"
  },
  "database-readonly": {
    "username": "my_user",
    "password": "my_password"
  }
}
```

### `out`: interacts with the supported Vault secrets engines to populate secrets

- `<secret_mount path>`: _required_ One or more map/hash/dictionary of the following YAML schema for specifying the secrets to populate.

```yaml
<secret_mount_path>:
  secrets:
    <path/to/secret>:
      <key>: <value>
    <path/to/other_secret>:
      <key>: <value>
      <key>: <value>
  engine: <secret engine> # supported values: kv1, kv2
  patch: <boolean> # default: false; also see notes below
```

Although optimally `patch` would be specified per path, this would be cumbersome in both implementation and usage, and therefore it is specified for all paths for a given `mount`. When `patch` is specified as `true`, then (from [Vault API PKG documentation](https://pkg.go.dev/github.com/hashicorp/vault/api#KVv2.Patch)):

> Patch additively updates the most recent version of a key-value secret, differentiating it from Put which will fully overwrite the previous data. Only the key-value pairs that are new or changing need to be provided.

The default value of `false` will trigger the `Put` behavior of overwriting/replacing all values at the specified secret path. **Note that the `patch` nested parameter only functions if the engine is kv2, and is ignored if the engine is kv1.**

### Metadata

Below is the general structure of the generated Concourse metadata.

```json
{
  "<MOUNT>-<PATH>-LeaseID": "secret lease id as string",
  "<MOUNT>-<PATH>-LeaseDuration": "secret lease duration as time.Duration in seconds",
  "<MOUNT>-<PATH>-Renewable": "whether secret is renewable as bool"
}
```

## Example

```yaml
resource_types:
- name: vault
  type: registry-image
  source:
    repository: matthewschuchard/concourse-vault-resource
    tag: 1.4

resources:
- name: vault
  type: vault
  source:
    address: https://mitodl.vault.com:8200
    auth_engine: aws
    namespace: root
- name: vault-secret-check
  type: vault
  source:
    address: https://mitodl.vault.com:8200
    auth_engine: token
    token: abcdefghijklmnopqrstuvwxyz09
    secret:
      engine: kv2
      mount: secret
      path: path/to/secret
  version:
    version: 3
- name: vault-secret-renew-and-check
  type: vault
  source:
    address: https://mitodl.vault.com:8200
    auth_engine: kubernetes
    vault_role: concourse-k8s-sa
    secret:
      engine: database
      path: readonly
      lease_id: 'AbCdEfGhIjKlMnOpQrStUvWx'

jobs:
- name: do something
  plan:
  - get: my-code
  - get: vault
    params:
      database-mitxonline:
        paths:
        - readonly
        - other_readonly
        engine: database
      secret:
        paths:
        - path/to/secret
        engine: kv2
      kv:
        paths:
        - path/to/secret
        engine: kv1
  - put: vault
    params:
      secret:
        secrets:
          path/to/secret:
            key: value
            other_key: other_value
        engine: kv2
        patch: true
      kv:
        secrets:
          path/to/secret:
            key: value
          path/to/other_secret:
            key: value
        engine: kv1
  - get: vault-secret-check
```

## Contributing
Code should pass all unit and acceptance tests. New features should involve new unit tests.

Please consult the GitHub Project for the current development roadmap.
