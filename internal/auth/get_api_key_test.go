package auth

import (
	"errors"
	"net/http"
	"testing"
)

func TestGetAPIKey(t *testing.T) {
	tests := []struct {
		name        string
		headers     http.Header
		wantKey     string
		wantErr     error
		wantErrText string
	}{
		{
			name: "valid ApiKey header",
			headers: http.Header{
				"Authorization": []string{"ApiKey secret-key-123"},
			},
			wantKey: "secret-key-123",
			wantErr: nil,
		},
		{
			name:        "missing Authorization header",
			headers:     http.Header{},
			wantKey:     "",
			wantErr:     ErrNoAuthHeaderIncluded,
		},
		{
			name: "wrong scheme prefix",
			headers: http.Header{
				"Authorization": []string{"Bearer secret-key-123"},
			},
			wantKey:     "",
			wantErrText: "malformed authorization header",
		},
		{
			name: "missing key after ApiKey",
			headers: http.Header{
				"Authorization": []string{"ApiKey"},
			},
			wantKey:     "",
			wantErrText: "malformed authorization header",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gotKey, gotErr := GetAPIKey(tc.headers)

			if gotKey != tc.wantKey {
				t.Errorf("GetAPIKey() gotKey = %q, want %q", gotKey, tc.wantKey)
			}

			if tc.wantErr != nil {
				if !errors.Is(gotErr, tc.wantErr) {
					t.Errorf("GetAPIKey() gotErr = %v, want %v", gotErr, tc.wantErr)
				}
				return
			}

			if tc.wantErrText != "" {
				if gotErr == nil {
					t.Fatalf("GetAPIKey() gotErr = nil, want error containing %q", tc.wantErrText)
				}
				if gotErr.Error() != tc.wantErrText {
					t.Errorf("GetAPIKey() gotErr = %q, want %q", gotErr.Error(), tc.wantErrText)
				}
				return
			}

			if gotErr != nil {
				t.Errorf("GetAPIKey() unexpected error: %v", gotErr)
			}
		})
	}
}
