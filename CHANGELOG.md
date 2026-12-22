### 1.4.3 (Next)
- Fix lease id validation.
- Fix `check` step failure for KV1 secrets.
- Fix SSH and Kubernetes credential generation
- Add `ip`, `username`, and `kubernetes_namespace` parameters.
- Validate AppRole push and pull not simultaneously specified.
- Calculate expiration time for dynamic secrets with UTC instead of system time.
- Log error when Concourse output file path for secrets JSON is unspecified.
- Fix log noise from test helpers.

### 1.4.2
- Error on dynamic secret renewal without lease id.
- Expand permissiveness of Vault token validation.
- Fix secret identifier in `in` step when `mount` is omitted from `source`.
- Fix spurious warning when version is omitted for KV1 secret during `get`.
- Fix consecutive renewals of dynamic secrets.
- Fix orphaned credential generation during version check of dynamic secrets.

### 1.4.1
- Minor optimizations to Vault client authentication validation.
- Improve dynamic secret lease ID validation.
- Avoid variable collision with package during Vault address validation.
- Safeguard secrets file output path determination.

### 1.4.0
- Add support for Vault Enterprise namespaces.
- Add support for Vault AppRole authentication in "pull" mode.
- Support Vault Azure IMDS authentication method.

### 1.3.1
- Properly model nested struct fields as optional when documented as such.
- Improve required parameter validation.
- Fix issues occurring during `check` step when `version` parameter is omitted.

### 1.3.0
- Support Vault Kubernetes authentication method.
- Support Vault AppRole authentication method in "push" mode.
- `auth_engine` source parameter now required and not optional.
- Generalize authentication parameters to `auth_mount` and `vault_role`.

### 1.2.4
- Minor code optimization.
- Explicitly marshal Concourse metadata values as Strings.
- Fix error returned for KV secret with nonexistent specified version.
- Improve authentication token format validation.
- Improve lease id validation.

### 1.2.3
- Improve metadata formatting.
- Improve credential generation and expiratiom time calculation.
- Validate raw secret before metadata conversion.
- Improve error logging.
- Fix incorrect returned version of dynamic secret post-renewal.
- Fix validation of secret renewal in `check` step.

### 1.2.2
- Improve expiration time format in metadata version.
- Properly utilize `aws_mount_path` `source` parameter.
- Improve Vault client initialization efficiency.

### 1.2.1
- Various code optimization and improvements.

### 1.2.0
- Remove `renew` parameter from in/get step.
- Add Azure, Consul, Kubernetes, Nomad, RabbitMQ, SSH, and Terraform Cloud secret engine generate credentials support.

### 1.1.1
- Improve Lease ID validation.
- Warn instead of error if a single secret interaction fails.
- Do not attempt to append secret metadata if secret interaction fails.

### 1.1.0
- `check` step automatic renewal of dynamic secrets (beta).

### 1.0.2
- Gracefully handle errors instead of simple logging and panic.
- Fix error collection for Vault read/write interactions during in/out steps.

### 1.0.1
- Improve Vault config validation and defaults.
- Collect all errors during Vault interactions for logging.

### 1.0.0
- Initial release.
