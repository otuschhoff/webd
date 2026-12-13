package app

import (
	"encoding/json"
	"fmt"
	"sync"

	gjsonschema "github.com/google/jsonschema-go/jsonschema"
)

const sourceConfigSchemaJSON = `{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "additionalProperties": false,
  "required": ["routes"],
  "properties": {
    "routes": {
      "type": "array",
      "minItems": 1,
      "items": {
        "type": "object",
        "additionalProperties": false,
        "required": ["path"],
        "properties": {
          "path": {
            "type": "string",
            "pattern": "^(/.*)?$"
          },
          "handler": {
            "type": "string",
            "minLength": 1
          },
          "websocket": {
            "anyOf": [
              {"type": "string", "minLength": 1},
              {"type": "boolean", "enum": [false]}
            ]
          },
          "rewrite_location": {
            "type": "object",
            "additionalProperties": false,
            "required": ["match", "replace"],
            "properties": {
              "match": {
                "type": "string",
                "minLength": 1
              },
              "replace": {
                "type": "string"
              }
            }
          },
          "rewrite_base_href": {
            "type": "boolean"
          },
          "rewrite_host": {
            "type": "string",
            "minLength": 1
          },
          "redirect": {
            "type": "string",
            "minLength": 1,
            "description": "301 target. With a handler on the same normalized path, only the exact path redirects."
          },
          "allowed_ipv4": {
            "type": "array",
            "items": {
              "type": "string",
              "minLength": 1
            }
          },
          "browse": {
            "type": "boolean"
          },
          "insecure": {
            "type": "boolean"
          },
          "abortive_close": {
            "type": "boolean"
          },
          "trusted_ca": {
            "type": "object",
            "additionalProperties": false,
            "required": ["name", "cert_path"],
            "properties": {
              "name": {
                "type": "string",
                "minLength": 1
              },
              "cert_path": {
                "type": "string",
                "minLength": 1
              }
            }
          }
        },
        "anyOf": [
          {
            "required": ["handler"]
          },
          {
            "required": ["redirect"]
          }
        ]
      }
    },
    "templates": {
      "type": "object",
      "additionalProperties": false,
      "properties": {
        "ipv4": {
          "type": "object",
          "additionalProperties": {
            "type": "array",
            "minItems": 1,
            "items": {
              "type": "string",
              "minLength": 1
            }
          }
        },
        "handler": {
          "type": "object",
          "additionalProperties": {
            "type": "string",
            "minLength": 1
          }
        }
      }
    }
  }
}`

const runtimeConfigSchemaJSON = `{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "additionalProperties": false,
  "required": ["routes"],
  "properties": {
    "routes": {
      "type": "array",
      "minItems": 1,
      "items": {
        "type": "object",
        "additionalProperties": false,
        "required": ["path"],
        "properties": {
          "path": {
            "type": "string",
            "pattern": "^(/.*)?$"
          },
          "allowed_ipv4_ranges": {
            "type": "array",
            "items": {
              "type": "object",
              "additionalProperties": false,
              "required": ["start", "end"],
              "properties": {
                "start": {
                  "type": "integer",
                  "minimum": 0,
                  "maximum": 4294967295
                },
                "end": {
                  "type": "integer",
                  "minimum": 0,
                  "maximum": 4294967295
                }
              }
            }
          },
          "browse": {
            "type": "boolean"
          },
          "redirect": {
            "type": "string",
            "minLength": 1,
            "description": "301 target. With a handler on the same normalized path, only the exact path redirects."
          },
          "websocket_handler": {
            "type": "object",
            "additionalProperties": false,
            "properties": {
              "protocol": {
                "type": "string",
                "enum": ["http", "https", "ws", "wss"]
              },
              "hostname": {
                "type": "string",
                "minLength": 1
              },
              "port": {
                "type": "integer",
                "minimum": 1,
                "maximum": 65535
              },
              "path": {
                "type": "string",
                "pattern": "^/.*"
              },
              "raw_query": {
                "type": "string"
              },
              "ipv4_addresses": {
                "type": "array",
                "minItems": 1,
                "items": {
                  "type": "string",
                  "minLength": 1
                }
              },
              "abortive_close": {
                "type": "boolean"
              },
              "trusted_ca": {
                "type": "object",
                "additionalProperties": false,
                "required": ["name", "file"],
                "properties": {
                  "name": {
                    "type": "string",
                    "minLength": 1
                  },
                  "file": {
                    "type": "string",
                    "minLength": 1
                  },
                  "pin_cert": {
                    "type": "boolean"
                  }
                }
              }
            },
            "required": ["protocol", "hostname", "port", "ipv4_addresses"]
          },
          "rewrite_location": {
            "type": "object",
            "additionalProperties": false,
            "required": ["match", "replace"],
            "properties": {
              "match": {
                "type": "string",
                "minLength": 1
              },
              "replace": {
                "type": "string"
              }
            }
          },
          "rewrite_base_href": {
            "type": "boolean"
          },
          "rewrite_host": {
            "type": "string",
            "minLength": 1
          },
          "handler": {
            "type": "object",
            "additionalProperties": false,
            "properties": {
              "protocol": {
                "type": "string",
                "enum": ["http", "https", "ws", "wss", "file"]
              },
              "hostname": {
                "type": "string",
                "minLength": 1
              },
              "port": {
                "type": "integer",
                "minimum": 1,
                "maximum": 65535
              },
              "path": {
                "type": "string",
                "pattern": "^/.*"
              },
              "raw_query": {
                "type": "string"
              },
              "ipv4_addresses": {
                "type": "array",
                "minItems": 1,
                "items": {
                  "type": "string",
                  "minLength": 1
                }
              },
              "abortive_close": {
                "type": "boolean"
              },
              "trusted_ca": {
                "type": "object",
                "additionalProperties": false,
                "required": ["name", "file"],
                "properties": {
                  "name": {
                    "type": "string",
                    "minLength": 1
                  },
                  "file": {
                    "type": "string",
                    "minLength": 1
                  },
                  "pin_cert": {
                    "type": "boolean"
                  }
                }
              }
            },
            "oneOf": [
              {
                "required": ["protocol", "hostname", "port", "ipv4_addresses"],
                "properties": {
                  "protocol": {
                    "enum": ["http", "https", "ws", "wss"]
                  }
                }
              },
              {
                "required": ["protocol", "path"],
                "properties": {
                  "protocol": {
                    "const": "file"
                  }
                }
              }
            ]
          }
        },
        "dependentRequired": {
          "websocket_handler": ["handler"],
          "rewrite_location": ["handler"],
          "rewrite_base_href": ["handler"],
          "rewrite_host": ["handler"]
        },
        "anyOf": [
          {
            "required": ["handler"]
          },
          {
            "required": ["redirect"]
          }
        ]
      }
    }
  }
}`

//nolint:gochecknoglobals // Compiled embedded JSON schemas are immutable and initialized once.
var (
	sourceResolved = sync.OnceValues(func() (*gjsonschema.Resolved, error) {
		return resolveSchema(sourceConfigSchemaJSON)
	})
	runtimeResolved = sync.OnceValues(func() (*gjsonschema.Resolved, error) {
		return resolveSchema(runtimeConfigSchemaJSON)
	})
)

// ValidateSourceConfig validates a source YAML configuration value against the embedded JSON schema.
func ValidateSourceConfig(instance any) error {
	rs, err := sourceResolved()
	if err != nil {
		return err
	}
	normalized, err := normalizeSchemaInstance(instance)
	if err != nil {
		return fmt.Errorf("normalize source config for schema validation: %w", err)
	}
	if err := rs.Validate(normalized); err != nil {
		return fmt.Errorf("source config schema validation failed: %w", err)
	}
	return nil
}

// ValidateRuntimeConfig validates a runtime JSON configuration value against the embedded JSON schema.
func ValidateRuntimeConfig(instance any) error {
	rs, err := runtimeResolved()
	if err != nil {
		return err
	}
	normalized, err := normalizeSchemaInstance(instance)
	if err != nil {
		return fmt.Errorf("normalize runtime config for schema validation: %w", err)
	}
	return validateRuntimeInstance(rs, normalized)
}

// ValidateDecodedRuntimeConfig validates a value decoded by json.Unmarshal
// into an empty interface without normalizing it a second time.
func ValidateDecodedRuntimeConfig(instance any) error {
	rs, err := runtimeResolved()
	if err != nil {
		return err
	}
	return validateRuntimeInstance(rs, instance)
}

func validateRuntimeInstance(rs *gjsonschema.Resolved, instance any) error {
	if err := rs.Validate(instance); err != nil {
		return fmt.Errorf("runtime config schema validation failed: %w", err)
	}
	return nil
}

// jsonschema-go validates JSON-typed values. Marshal/unmarshal coerces structs
// into map/slice/scalar forms accepted by the validator.
func normalizeSchemaInstance(instance any) (any, error) {
	if instance == nil {
		return nil, nil
	}
	b, err := json.Marshal(instance)
	if err != nil {
		return nil, fmt.Errorf("marshal schema instance: %w", err)
	}
	var normalized any
	if err := json.Unmarshal(b, &normalized); err != nil {
		return nil, fmt.Errorf("unmarshal schema instance: %w", err)
	}
	return normalized, nil
}

func resolveSchema(schemaJSON string) (*gjsonschema.Resolved, error) {
	var schema gjsonschema.Schema
	if err := json.Unmarshal([]byte(schemaJSON), &schema); err != nil {
		return nil, fmt.Errorf("parse embedded json schema: %w", err)
	}
	rs, err := schema.Resolve(nil)
	if err != nil {
		return nil, fmt.Errorf("resolve embedded json schema: %w", err)
	}
	return rs, nil
}
