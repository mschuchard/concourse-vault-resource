package concourse

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"regexp"

	"github.com/mschuchard/concourse-vault-resource/enum"
)

// custom type structs supporting concourse models for input and outputs
// check/source/version
type checkRequest struct {
	Source  Source   `json:"source"`
	Version *Version `json:"version,omitempty"`
}

type checkResponse []Version

type Source struct {
	AuthEngine enum.AuthEngine `json:"auth_engine"`
	Address    string          `json:"address,omitempty"`
	Insecure   bool            `json:"insecure,omitempty"`
	AuthMount  string          `json:"auth_mount,omitempty"`
	VaultRole  string          `json:"vault_role,omitempty"`
	SecretID   string          `json:"secret_id,omitempty"`
	WrapToken  string          `json:"wrap_token,omitempty"`
	AzResource string          `json:"azure_resource,omitempty"`
	Token      string          `json:"token,omitempty"`
	Namespace  string          `json:"namespace,omitempty"`
	Secret     *SecretSource   `json:"secret,omitempty"`
}

type SecretSource struct {
	Engine  enum.SecretEngine `json:"engine"`
	Mount   string            `json:"mount"`
	Path    string            `json:"path"`
	LeaseId string            `json:"lease_id,omitempty"`
	CredentialParams
}

// engine specific inputs for dynamic credential generation
type CredentialParams struct {
	IP                  string `json:"ip,omitempty"`                   // ssh only (required)
	Username            string `json:"username,omitempty"`             // ssh only (optional)
	KubernetesNamespace string `json:"kubernetes_namespace,omitempty"` // kubernetes only (required)
}

type Version struct {
	Version string `json:"version"`
}

// in/get
type inRequest struct {
	// key is secret mount
	Params  map[string]secrets `json:"params"`
	Source  Source             `json:"source"`
	Version Version            `json:"version"`
}

type secrets struct {
	Engine enum.SecretEngine `json:"engine"`
	Paths  []string          `json:"paths"`
	CredentialParams
}

type response struct {
	Metadata []MetadataEntry `json:"metadata"`
	Version  responseVersion `json:"version"`
}

type MetadataEntry struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type responseVersion map[string]string // key is "<mount>-<path>" and value is version of secret

// out/put (response same as in/get)
type outRequest struct {
	Params map[string]secretsPut `json:"params"` // key is secret mount
	Source Source                `json:"source"`
}

type secretsPut struct {
	Engine enum.SecretEngine `json:"engine"`
	Patch  bool              `json:"patch"`
	// key is secret path
	Secrets SecretValues `json:"secrets"`
}

type SecretValues map[string]secretValue // key is secret "<mount>-<path>", and value is secret keys and values

type secretValue map[string]any // key-value pairs would be arbitrary for kv1 and kv2, but are standardized schema for credential generators

// lease id validation regex for below constructor
var leaseIDRegex = regexp.MustCompile(`^[0-9A-Za-z]{24}(\.[0-9A-Za-z]+)?$`) // 24 base62 characters, and namespace id suffix if in a namespace

// checkRequest constructor with pipeline param as io.Reader but typically os.Stdin *os.File input because concourse
func NewCheckRequest(pipelineJSON io.Reader) (*checkRequest, error) {
	// read, decode, and unmarshal the pipeline json io.Reader, and assign to the inRequest pointer
	var checkRequest checkRequest
	if err := json.NewDecoder(pipelineJSON).Decode(&checkRequest); err != nil {
		log.Print("error decoding pipeline input from JSON")
		return nil, err
	}

	// validate required params
	if len(checkRequest.Source.AuthEngine) == 0 {
		log.Print("auth_engine is a required parameter")
		return nil, errors.New("no auth engine specified")
	}

	// skip validation if secretsource omitted
	if checkRequest.Source.Secret != nil {
		// validate version not specified for kv1
		secretSource := checkRequest.Source.Secret
		if secretSource.Engine == enum.KeyValue1 && checkRequest.Version != nil && checkRequest.Version.Version != "0" { // "0" is the dummy version returned by check
			log.Print("version cannot be specified in conjunction with a kv version 1 engine secret")
			return nil, errors.New("secret version specified with kv1")
		}

		// validate lease id if specified
		if len(secretSource.LeaseId) > 0 {
			if !leaseIDRegex.MatchString(secretSource.LeaseId) {
				log.Printf("the specified lease id %s is invalid", secretSource.LeaseId)
				return nil, errors.New("invalid lease id parameter")
			}
		}
	} else {
		log.Print("secret not specified in source, and therefore no secret renewal or specific version targeting will occur")
	}

	return &checkRequest, nil
}

// checkResponse constructor
func NewCheckResponse(versions []Version) checkResponse {
	// return slice of version
	return versions
}

// inRequest constructor with pipeline param as io.Reader but typically os.Stdin *os.File input because concourse
func NewInRequest(pipelineJSON io.Reader) (*inRequest, error) {
	// read, decode, and unmarshal the pipeline json io.Reader, and assign to the inRequest pointer
	var inRequest inRequest
	if err := json.NewDecoder(pipelineJSON).Decode(&inRequest); err != nil {
		log.Print("error decoding pipeline input from JSON")
		return nil, err
	}

	// validate required params
	if len(inRequest.Source.AuthEngine) == 0 {
		log.Print("auth_engine is a required parameter")
		return nil, errors.New("no auth engine specified")
	}

	// these conditionals are evaluated multiple times so assign here
	noSourceSecret := inRequest.Source.Secret == nil
	noParamsSecret := inRequest.Params == nil

	// info message for request version specified and params usage
	if inRequest.Version != (Version{}) && !noParamsSecret {
		log.Print("version is ignored in the get step with params as it must be tied to a specific secret path")
	}

	// validate params versus source.secret
	if !noSourceSecret && !noParamsSecret {
		log.Print("secrets cannot be simultaneously specified in both source and params")
		return nil, errors.New("dual secrets specified")
	} else if noSourceSecret && noParamsSecret {
		log.Print("one secret must be specified in source, or one or more secrets in params, and neither was specified")
		return nil, errors.New("no secrets specified")
	}

	// return reference
	return &inRequest, nil
}

// in/out response constructor
func NewResponse() *response {
	// return initialized reference
	return &response{
		Version:  responseVersion{},
		Metadata: []MetadataEntry{},
	}
}

// outRequest constructor with pipeline param as io.Reader but typically os.Stdin *os.File input because concourse
func NewOutRequest(pipelineJSON io.Reader) (*outRequest, error) {
	// read, decode, and unmarshal the pipeline json io.Reader, and assign to the outRequest pointer
	var outRequest outRequest
	if err := json.NewDecoder(pipelineJSON).Decode(&outRequest); err != nil {
		log.Print("error decoding pipeline input from JSON")
		return nil, err
	}

	// validate
	if len(outRequest.Source.AuthEngine) == 0 {
		log.Print("auth_engine is a required parameter")
		return nil, errors.New("no auth engine specified")
	}
	if outRequest.Source.Secret != nil {
		log.Print("specifying a secret in source for a put step has no effect, and that value will be ignored during this step execution")
	}
	if outRequest.Params == nil {
		log.Print("no secret parameters were specified for this put step")
		return nil, errors.New("empty params")
	}

	// return reference
	return &outRequest, nil
}
