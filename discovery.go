package scim

import (
	"context"
	"encoding/json"

	authentication "github.com/faustbrian/go-authentication/v2"
)

type bulkDiscoverySelection struct {
	policy   BulkPolicy
	admit    func(context.Context) *Error
	bulkOnly bool
}

// ReadServiceProviderConfigWithBulk renders discovery for an explicitly
// selected Bulk executor. Composition must supply the effective policy from
// the actual executor on this same connection, not an independent setting.
// It retains ordinary discovery authentication, authorization, bounds, and
// timeout. Neither this service nor ordinary discovery is modified, and this
// method does not execute or route Bulk requests. If supplied, admit is borrowed
// for one synchronous call after current authentication and authorization and
// before rendering. It must respect ctx and return nil to allow the read.
func (s *UsersService) ReadServiceProviderConfigWithBulk(ctx context.Context, credential authentication.BearerCredential, policy BulkPolicy, admit func(context.Context) *Error) (Response, error) {
	return s.readServiceProviderConfigWithBulk(ctx, credential, bulkDiscoverySelection{policy: policy, admit: admit})
}

// ReadServiceProviderConfigForBulkOnly describes a credential whose selected
// protocol surface is Bulk and discovery. Versioned Bulk children support
// PATCH and ETags but have no collection filtering or sorting. The effective
// page and decoded Bulk limits still come from the same selected service and
// executor. Authentication, authorization, bounds, and the optional borrowed
// admission have the same semantics as ReadServiceProviderConfigWithBulk.
func (s *UsersService) ReadServiceProviderConfigForBulkOnly(ctx context.Context, credential authentication.BearerCredential, policy BulkPolicy, admit func(context.Context) *Error) (Response, error) {
	return s.readServiceProviderConfigWithBulk(ctx, credential, bulkDiscoverySelection{policy: policy, admit: admit, bulkOnly: true})
}

func (s *UsersService) readServiceProviderConfigWithBulk(ctx context.Context, credential authentication.BearerCredential, selection bulkDiscoverySelection) (Response, error) {
	if s == nil || s.service == nil {
		return Response{}, failure(503, "")
	}
	if !selection.policy.valid() {
		return Response{}, failure(400, "invalidValue")
	}
	selected := *s.service
	selected.bulkDiscovery = selection
	return selected.execute(ctx, Request{Operation: ServiceProviderConfig, Credential: credential})
}

func (s *protocolService) discovery(op Operation, id string) (any, error) {
	profiles := s.discoveryProfiles
	if len(profiles) == 0 {
		profiles = []discoveryProfile{{resource: s.profile, extensions: s.config.Extensions}}
	}
	switch op {
	case ServiceProviderConfig:
		return s.serviceProviderConfig(), nil
	case ResourceTypeGet, ResourceTypesList:
		docs := []any{}
		for _, profile := range profiles {
			extensions := []any{}
			for _, schema := range profile.extensions {
				extensions = append(extensions, map[string]any{"schema": schema.ID, "required": false})
			}
			resource := profile.resource
			d := map[string]any{"schemas": []string{resourceTypeSchema}, "id": resource.schema.Name, "name": resource.schema.Name, "endpoint": resource.endpoint, "schema": resource.schema.ID, "schemaExtensions": extensions}
			if op == ResourceTypeGet && id == resource.schema.Name {
				return d, nil
			}
			docs = append(docs, d)
		}
		if op == ResourceTypeGet {
			return nil, failure(404, "")
		}
		return listDocument(docs, len(docs), 1), nil
	case SchemaGet, SchemasList:
		docs := []any{}
		seen := map[string]bool{}
		for _, profile := range profiles {
			for _, schema := range append([]Schema{profile.resource.schema}, profile.extensions...) {
				if seen[schema.ID] {
					continue
				}
				seen[schema.ID] = true
				doc := map[string]any{"schemas": []string{schemaSchema}, "id": schema.ID, "name": schema.Name, "description": schema.Description, "attributes": schema.Attributes}
				if op == SchemaGet && id == schema.ID {
					return doc, nil
				}
				docs = append(docs, doc)
			}
		}
		if op == SchemaGet {
			return nil, failure(404, "")
		}
		return listDocument(docs, len(docs), 1), nil
	}
	return nil, failure(501, "")
}

func (s *protocolService) serviceProviderConfig() map[string]any {
	patch, query, etag := true, !s.bulkDiscovery.bulkOnly, true
	bulk := s.bulkDiscovery.policy
	if profile := s.providerCapabilities; profile.selected {
		patch, query, etag = profile.SupportsPatch(), profile.SupportsFilterAndSort(), profile.SupportsETag()
		bulk = profile.GroupBulkPolicy()
	}
	document := map[string]any{
		"schemas":        []string{configSchema},
		"patch":          map[string]any{"supported": patch},
		"bulk":           map[string]any{"supported": bulk != (BulkPolicy{}), "maxOperations": bulk.MaxOperations, "maxPayloadSize": bulk.MaxPayloadBytes},
		"filter":         map[string]any{"supported": query, "maxResults": s.config.Limits.PageMax},
		"changePassword": map[string]any{"supported": false},
		"sort":           map[string]any{"supported": query},
		"etag":           map[string]any{"supported": etag},
		"authenticationSchemes": []any{map[string]any{
			"type": "oauthbearertoken", "name": "OAuth Bearer Token", "description": "Scoped bearer token",
			"specUri": "https://www.rfc-editor.org/rfc/rfc6750", "primary": true,
		}},
	}
	if s.config.DocumentationURI != "" {
		document["documentationUri"] = s.config.DocumentationURI
	}
	return document
}

func listDocument(resources []any, total, start int) map[string]any {
	return map[string]any{"schemas": []string{listSchema}, "Resources": resources, "totalResults": total, "startIndex": start, "itemsPerPage": len(resources)}
}
func (s *protocolService) encode(doc any) ([]byte, error) {
	if _, err := encodedSize(doc, s.config.Limits.ResponseBytes); err != nil {
		return nil, err
	}
	body, e := json.Marshal(doc)
	if e != nil {
		return nil, failure(503, "")
	}
	if len(body) > s.config.Limits.ResponseBytes {
		return nil, failure(400, "tooMany")
	}
	// Discovery and individual resources obey the same structural admission bounds.
	// List containers have their own byte/page bounds; each item is checked apart.
	return body, nil
}
func (s *protocolService) encodeResource(doc any) ([]byte, error) {
	b, e := s.encode(doc)
	if e != nil {
		return nil, e
	}
	l := s.config.Limits
	l.BodyBytes = l.ResponseBytes
	if _, e = decodeObject(b, l); e != nil {
		return nil, failure(503, "")
	}
	return b, nil
}

func (s *protocolService) encodeDiscovery(doc any) ([]byte, error) {
	// Collections are bounded as documents too, rather than bypassing structural
	// limits simply because their items were derived from trusted configuration.
	body, e := s.encode(doc)
	if e != nil {
		return nil, e
	}
	limits := s.config.Limits
	limits.BodyBytes = limits.ResponseBytes
	if _, e = decodeObject(body, limits); e != nil {
		return nil, failure(503, "")
	}
	return body, nil
}
