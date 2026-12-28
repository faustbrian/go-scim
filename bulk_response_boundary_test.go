package scim_test

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	scim "github.com/faustbrian/go-scim"
)

// failingWriter accepts writes until its budget of calls is spent, then
// fails or short-writes the next call.
type failingWriter struct {
	calls, failAt int
	short         bool
	out           bytes.Buffer
}

var errSyntheticWrite = errors.New("synthetic write failure")

func (w *failingWriter) Write(p []byte) (int, error) {
	w.calls++
	if w.calls == w.failAt {
		if w.short {
			return len(p) - 1, nil
		}
		return 0, errSyntheticWrite
	}
	return w.out.Write(p)
}

// TestPreflightBulkResponseRefusesEachInvalidPolicy refuses a byte bound or
// detail bound outside the documented range and an oversized base URL.
func TestPreflightBulkResponseRefusesEachInvalidPolicy(t *testing.T) {
	plan := parseBulkPlan(t, bulkEnvelope(`{"method":"DELETE","path":"/Groups/one"}`, ""))
	for name, change := range map[string]func(*scim.BulkResponsePolicy, *string){
		"bound under 16KiB": func(p *scim.BulkResponsePolicy, _ *string) { p.MaxBytes = 16*1024 - 1 },
		"bound over 4MiB":   func(p *scim.BulkResponsePolicy, _ *string) { p.MaxBytes = 4*1024*1024 + 1 },
		"negative detail":   func(p *scim.BulkResponsePolicy, _ *string) { p.ErrorDetailBytes = -1 },
		"detail over default": func(p *scim.BulkResponsePolicy, _ *string) {
			p.ErrorDetailBytes = scim.DefaultLimits().ErrorDetailBytes + 1
		},
		"base URL over a limit": func(_ *scim.BulkResponsePolicy, u *string) {
			*u = "https://directory.example/" + strings.Repeat("a", scim.DefaultLimits().StringBytes)
		},
	} {
		policy, base := scim.DefaultBulkResponsePolicy(), "https://directory.example/v2"
		change(&policy, &base)
		_, err := scim.PreflightBulkResponse(plan, base, policy)
		requireSCIMError(t, err, 400, "invalidValue", "an invalid bulk response policy was admitted: "+name)
	}
	response, err := scim.PreflightBulkResponse(plan, "https://directory.example/v2", scim.DefaultBulkResponsePolicy())
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprintf("%v|%+v|%#v", response, response, response); got != "scim.BulkResponsePlan(redacted)|scim.BulkResponsePlan(redacted)|scim.BulkResponsePlan(redacted)" {
		t.Fatal("a bulk response plan printed its contents", got)
	}
}

// TestBulkResponseWriteReportsEachWriterFailure refuses a nil writer and a
// result count that differs from the plan, and returns the writer's own
// error, or io.ErrShortWrite, at every write position.
func TestBulkResponseWriteReportsEachWriterFailure(t *testing.T) {
	plan := parseBulkPlan(t, bulkEnvelope(`{"method":"DELETE","path":"/Groups/one"},{"method":"DELETE","path":"/Groups/two"}`, ""))
	response, err := scim.PreflightBulkResponse(plan, "https://directory.example/v2", scim.DefaultBulkResponsePolicy())
	if err != nil {
		t.Fatal(err)
	}
	results := []scim.BulkChildResult{{Status: scim.BulkChildSucceeded, Code: 204, ResourceID: "one"}, {Status: scim.BulkChildSucceeded, Code: 204, ResourceID: "two"}}
	requireSCIMError(t, response.Write(nil, results), 500, "", "a nil writer was accepted")
	requireSCIMError(t, response.Write(io.Discard, results[:1]), 500, "", "a short result list was accepted")
	// Writes are: open, child one, comma, child two, close.
	for failAt := 1; failAt <= 5; failAt++ {
		for _, short := range []bool{false, true} {
			w := &failingWriter{failAt: failAt, short: short}
			err := response.Write(w, results)
			want := errSyntheticWrite
			if short {
				want = io.ErrShortWrite
			}
			if !errors.Is(err, want) || w.calls != failAt {
				t.Fatal("a writer failure was lost or writing continued", failAt, short, err, w.calls)
			}
		}
	}
}
