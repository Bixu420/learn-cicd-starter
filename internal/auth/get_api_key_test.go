package auth

import (
	"net/http"
	"testing"
)

func TestGetAPIKey(t *testing.T) {
	tests := []struct {
		name      string
		authorize string
		wantKey   string
		wantErr   string
	}{
		{
			name:      "valid API key",
			authorize: "ApiKey secret-token",
			wantKey:   "secret-token",
		},
		{
			name:    "missing authorization header",
			wantErr: ErrNoAuthHeaderIncluded.Error(),
		},
		{
			name:      "missing API key",
			authorize: "ApiKey",
			wantErr:   "malformed authorization header",
		},
		{
			name:      "wrong authorization scheme",
			authorize: "Bearer secret-token",
			wantErr:   "malformed authorization header",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			headers := make(http.Header)
			if tt.authorize != "" {
				headers.Set("Authorization", tt.authorize)
			}

			gotKey, err := GetAPIKey(headers)
			if tt.wantErr != "" {
				if err == nil || err.Error() != tt.wantErr {
					t.Fatalf("GetAPIKey() error = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("GetAPIKey() unexpected error: %v", err)
			}
			if gotKey != tt.wantKey {
				t.Errorf("GetAPIKey() = %q, want %q", gotKey, tt.wantKey)
			}
		})
	}
}
