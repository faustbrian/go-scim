package scim

import "testing"

// TestValidBinaryAdmitsOnlyStrictBase64 admits padded and unpadded standard
// base64 and refuses line breaks, URL-safe or non-canonical encodings.
func TestValidBinaryAdmitsOnlyStrictBase64(t *testing.T) {
	for _, text := range []string{"", "YWJj", "YWI=", "YWI"} {
		if !validBinary(text) {
			t.Fatal("strict base64 was refused", text)
		}
	}
	for _, text := range []string{"YW\nJj", "YW\rJj", "YW-_", "YWJ=", "Y", "@@@@"} {
		if validBinary(text) {
			t.Fatal("non-strict base64 was admitted", text)
		}
	}
}

// TestValidReferenceAdmitsOnlyURIReferences admits absolute and relative URI
// references and refuses unsafe characters, broken escapes and brackets
// outside an authority.
func TestValidReferenceAdmitsOnlyURIReferences(t *testing.T) {
	for _, text := range []string{"", "https://example.test/Users/1", "/Users/1", "Users/1?x=1#f", "https://[::1]/a", "https://example.test", "a%20b", "urn:example:x"} {
		if !validReference(text) {
			t.Fatal("a URI reference was refused", text)
		}
	}
	for _, text := range []string{"a b", "a\"b", "a%2", "a%zz", "a%", "/a[b]", "https://example.test/a[1]", "https://example.test?x=[1]", "%gg"} {
		if validReference(text) {
			t.Fatal("an invalid URI reference was admitted", text)
		}
	}
}
