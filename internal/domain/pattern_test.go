package domain

import "testing"

func TestParsePattern_NormalizesThreeKinds(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		kind    Kind
		value   string
		display string
	}{
		{name: "精确域名", input: "Example.COM.", kind: Exact, value: "example.com", display: "example.com"},
		{name: "通配域名", input: "*.Example.com.", kind: Wildcard, value: "example.com", display: "*.example.com"},
		{name: "后缀域名", input: ".Example.com.", kind: Suffix, value: "example.com", display: ".example.com"},
		{name: "IDNA 域名", input: "*.bücher.example", kind: Wildcard, value: "xn--bcher-kva.example", display: "*.xn--bcher-kva.example"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParsePattern(tt.input)
			if err != nil {
				t.Fatalf("ParsePattern(%q) unexpected error: %v", tt.input, err)
			}
			if got.Kind != tt.kind || got.Value != tt.value || got.String() != tt.display {
				t.Errorf("ParsePattern(%q) = {%s %s} %q; want {%s %s} %q",
					tt.input, got.Kind, got.Value, got.String(), tt.kind, tt.value, tt.display)
			}
		})
	}
}

func TestParsePattern_RejectsInvalidPatterns(t *testing.T) {
	for _, input := range []string{"", " ", "*", "*.", ".", "a.*.com", "foo..com", "foo.com:443", "192.168.1.1", "*.192.168.1.1", "foo_bar.com", "foo.com/path"} {
		t.Run(input, func(t *testing.T) {
			if _, err := ParsePattern(input); err == nil {
				t.Fatalf("ParsePattern(%q) succeeded, want error", input)
			}
		})
	}
}

func TestPattern_MatchAndSpecificity(t *testing.T) {
	tests := []struct {
		name         string
		pattern      string
		host         string
		want         bool
		wantLabels   int
		wantKindRank int
	}{
		{name: "精确命中", pattern: "api.example.com", host: "api.example.com", want: true, wantLabels: 3, wantKindRank: 3},
		{name: "精确的子域不命中", pattern: "api.example.com", host: "x.api.example.com", want: false},
		{name: "通配命中一层", pattern: "*.example.com", host: "api.example.com", want: true, wantLabels: 2, wantKindRank: 2},
		{name: "通配命中多层", pattern: "*.example.com", host: "a.b.example.com", want: true, wantLabels: 2, wantKindRank: 2},
		{name: "通配不命中根域", pattern: "*.example.com", host: "example.com", want: false},
		{name: "后缀命中根域", pattern: ".example.com", host: "example.com", want: true, wantLabels: 2, wantKindRank: 1},
		{name: "后缀命中子域", pattern: ".example.com", host: "a.b.example.com", want: true, wantLabels: 2, wantKindRank: 1},
		{name: "后缀不命中相似域", pattern: ".example.com", host: "notexample.com", want: false},
		{name: "主机大小写与根点归一化", pattern: "example.com", host: "EXAMPLE.COM.", want: true, wantLabels: 2, wantKindRank: 3},
		{name: "IP 不匹配", pattern: "*.example.com", host: "192.168.1.1", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, err := ParsePattern(tt.pattern)
			if err != nil {
				t.Fatalf("ParsePattern(%q): %v", tt.pattern, err)
			}
			if got := p.Match(tt.host); got != tt.want {
				t.Errorf("Match(%q) = %v, want %v", tt.host, got, tt.want)
			}
			if tt.want {
				if got := p.SpecificityLabels(); got != tt.wantLabels {
					t.Errorf("SpecificityLabels() = %d, want %d", got, tt.wantLabels)
				}
				if got := p.KindRank(); got != tt.wantKindRank {
					t.Errorf("KindRank() = %d, want %d", got, tt.wantKindRank)
				}
			}
		})
	}
}

func TestNormalizeAuthority(t *testing.T) {
	tests := []struct {
		input    string
		host     string
		port     string
		wantErr  bool
		wantPort string
	}{
		{input: "API.Example.com.:443", host: "api.example.com", port: "443"},
		{input: "example.com", host: "example.com"},
		{input: "[2001:db8::1]:8443", host: "2001:db8::1", port: "8443"},
		{input: "192.0.2.1:8080", host: "192.0.2.1", port: "8080"},
		{input: "example.com:", wantErr: true},
		{input: ":443", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			host, port, err := NormalizeAuthority(tt.input)
			if (err != nil) != tt.wantErr {
				t.Fatalf("NormalizeAuthority(%q) err = %v, wantErr %v", tt.input, err, tt.wantErr)
			}
			if tt.wantErr {
				return
			}
			if host != tt.host || port != tt.port {
				t.Errorf("NormalizeAuthority(%q) = %q, %q; want %q, %q", tt.input, host, port, tt.host, tt.port)
			}
		})
	}
}

func TestNormalizeHost_RejectsPortAndBadLabels(t *testing.T) {
	for _, input := range []string{"", "example.com:443", "foo_bar.com", "foo..com", ".example.com", "*.example.com", "foo com"} {
		if _, err := NormalizeHost(input); err == nil {
			t.Errorf("NormalizeHost(%q) succeeded, want error", input)
		}
	}
}
