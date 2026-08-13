package main

import "testing"

func TestSanitizeName(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"00000000-0000-0000-0000-000000000010-example.com", "00000000-0000-0000-0000-000000000010-example.com"},
		{"abc/def ghi:123", "abcdefghi123"},
		{"www.isecurify.co", "www.isecurify.co"},
		{"", "job"},
	}
	for _, c := range cases {
		if got := sanitizeName(c.in); got != c.want {
			t.Errorf("sanitizeName(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestSanitizeNameMaxLength(t *testing.T) {
	long := "a-very-long-scan-id-0123456789abcdef0123456789abcdef-0123456789abcdef-0123456789abcdef-0123456789abcdef"
	got := sanitizeName(long)
	if len(got) > 63 {
		t.Errorf("sanitizeName length = %d, want <= 63", len(got))
	}
}
