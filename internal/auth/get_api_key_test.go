package auth

import (
	"errors"
	"net/http"
	"testing"
)

func TestGetAPIKey(t *testing.T) {
	tests := []struct {
		name      string
		headers   http.Header
		wantKey   string
		wantError error
	}{
		{
			name: "valid API key",
			headers: http.Header{
				"Authorization": []string{"ApiKey my-secret-key"},
			},
			wantKey:   "my-secret-key",
			wantError: nil,
		},
		{
			name:      "missing authorization header",
			headers:   http.Header{},
			wantKey:   "",
			wantError: ErrNoAuthHeaderIncluded,
		},
		{
			name: "malformed authorization header - wrong prefix",
			headers: http.Header{
				"Authorization": []string{"Bearer my-secret-key"},
			},
			wantKey:   "",
			wantError: errors.New("malformed authorization header"),
		},
		{
			name: "malformed authorization header - missing key",
			headers: http.Header{
				"Authorization": []string{"ApiKey"},
			},
			wantKey:   "",
			wantError: errors.New("malformed authorization header"),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gotKey, gotErr := GetAPIKey(tc.headers)

			if gotKey != tc.wantKey {
				t.Errorf("got key %q, want %q", gotKey, tc.wantKey)
			}

			if tc.wantError == nil && gotErr != nil {
				t.Errorf("unexpected error: %v", gotErr)
			}
			if tc.wantError != nil {
				if gotErr == nil {
					t.Errorf("expected error %q, got nil", tc.wantError)
				} else if gotErr.Error() != tc.wantError.Error() {
					t.Errorf("got error %q, want %q", gotErr.Error(), tc.wantError.Error())
				}
			}
		})
	}
}