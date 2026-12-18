// SPDX-FileCopyrightText: Copyright 2023 The Minder Authors
// SPDX-License-Identifier: Apache-2.0

package http

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/mindersec/minder/internal/providers/credentials"
)

func TestRESTDo(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		targetURL  string
		noBaseURL  bool
		statusCode int
		wantErr    bool
	}{
		{
			name:       "matching base URL",
			statusCode: http.StatusOK,
		},
		{
			name:       "server error returns response",
			statusCode: http.StatusInternalServerError,
		},
		{
			name:       "no base URL",
			noBaseURL:  true,
			statusCode: http.StatusOK,
		},
		{
			name:      "wrong host",
			targetURL: "http://example.com",
			wantErr:   true,
		},
		{
			name:      "wrong scheme",
			targetURL: "https://127.0.0.1/api",
			wantErr:   true,
		},
		{
			name:      "scheme-relative URL",
			targetURL: "//127.0.0.1/api",
			wantErr:   true,
		},
		{
			name:      "URL with username and password",
			targetURL: "http://user:pass@127.0.0.1/foo",
			wantErr:   true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				assert.Equal(t, "Bearer test-token", request.Header.Get("Authorization"))
				writer.WriteHeader(tt.statusCode)
			}))
			t.Cleanup(server.Close)

			baseURL, err := url.Parse(server.URL)
			require.NoError(t, err)
			client := &REST{
				baseURL:    baseURL,
				cli:        server.Client(),
				credential: credentials.NewGitHubTokenCredential("test-token"),
			}
			if tt.noBaseURL {
				client.baseURL = nil
			}

			request, err := http.NewRequest(http.MethodGet, server.URL+"/test", nil)
			require.NoError(t, err)
			if tt.targetURL != "" {
				target, err := url.Parse(tt.targetURL)
				assert.NoError(t, err)
				request.URL = target
			}

			response, err := client.Do(context.Background(), request)
			if tt.wantErr {
				require.ErrorContains(t, err, "does not match client base URL")
				return
			}

			assert.NoError(t, err)
			require.NoError(t, err)
			require.NotNil(t, response)
			defer response.Body.Close()
			assert.Equal(t, tt.statusCode, response.StatusCode)
		})
	}
}
