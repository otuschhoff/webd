package server

import "testing"

func TestValidateRuntimeRoute(t *testing.T) {
	t.Parallel()

	disabledRewrite := false
	validHandler := Handler{
		Protocol:      " HTTP ",
		Hostname:      "example.test",
		Port:          65535,
		IPv4Addresses: []string{" ::ffff:192.0.2.1 "},
	}
	tests := []struct {
		name  string
		route Route
		want  string
	}{
		{
			name: "redirect syntax precedes ranges",
			route: Route{
				Redirect:          " ?query ",
				AllowedIPv4Ranges: []IPv4Range{{Start: 2, End: 1}},
			},
			want: `invalid redirect for path "/": " ?query "`,
		},
		{
			name: "ranges precede redirect options",
			route: Route{
				Redirect:          "new",
				AllowedIPv4Ranges: []IPv4Range{{Start: 2, End: 1}},
				Browse:            true,
			},
			want: `invalid allowed_ipv4_ranges entry for path "/": start 2 is greater than end 1`,
		},
		{
			name: "redirect location rewrite precedes base rewrite",
			route: Route{
				Redirect:        "https://example.test",
				RewriteLocation: &RewriteLocation{},
				RewriteBaseHref: &disabledRewrite,
			},
			want: `rewrite_location cannot be used with redirect for path "/"`,
		},
		{
			name: "paired redirect does not skip primary handler validation",
			route: Route{
				Redirect:         "new",
				Handler:          &Handler{Protocol: "bad"},
				WebsocketHandler: &Handler{Protocol: "bad"},
				RewriteHost:      "not/a/host",
			},
			want: `invalid handler protocol for path "/": "bad"`,
		},
		{
			name: "file handler rejects ignored websocket configuration",
			route: Route{
				Handler:          &Handler{Protocol: "file", Path: "/srv/site"},
				WebsocketHandler: &Handler{Protocol: "bad"},
				RewriteHost:      "not/a/host",
			},
			want: `websocket_handler is not supported for file handlers for path "/"`,
		},
		{
			name:  "primary path check precedes addresses",
			route: Route{Handler: &Handler{Protocol: "http", Hostname: "example.test", Port: 1, Path: "relative"}},
			want:  `handler path must begin with '/' for path "/": "relative"`,
		},
		{
			name: "native IPv6 rejected before trust",
			route: Route{Handler: &Handler{
				Protocol:      "http",
				Hostname:      "example.test",
				Port:          1,
				IPv4Addresses: []string{"::1"},
				TrustedCA:     &TrustedCA{},
			}},
			want: `invalid handler IPv4 address for path "/": "::1"`,
		},
		{
			name: "primary rewrite precedes websocket validation",
			route: Route{
				Handler:          &validHandler,
				RewriteHost:      "example.test:",
				WebsocketHandler: &Handler{},
			},
			want: `rewrite_host must not end with ':' for path "/"`,
		},
		{
			name: "mapped IPv4 and websocket relative path accepted by semantic validator",
			route: Route{
				Handler: &validHandler,
				WebsocketHandler: &Handler{
					Protocol:      "ws",
					Hostname:      "example.test",
					Port:          1,
					Path:          "relative",
					IPv4Addresses: []string{"192.0.2.1"},
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			err := Validate(&Config{Routes: []Route{tt.route}})
			if tt.want == "" {
				if err != nil {
					t.Errorf("Validate() = %v, want success", err)
				}
			} else if err == nil || err.Error() != tt.want {
				t.Errorf("Validate() = %v, want %q", err, tt.want)
			}
		})
	}
}
