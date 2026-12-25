package haproxy

import (
	"os"
	"regexp"
	"testing"
)

// A frontend outside the haproxytech defaults section has no timeouts and no log target.
func TestBaseConfigFrontendsUseControllerDefaults(t *testing.T) {
	cfg, err := os.ReadFile("../../fs/usr/local/etc/haproxy/haproxy.cfg")
	if err != nil {
		t.Fatal(err)
	}
	frontends := regexp.MustCompile(`(?m)^frontend .*$`).FindAllString(string(cfg), -1)
	if len(frontends) == 0 {
		t.Fatal("no frontend found")
	}
	for _, f := range frontends {
		if !regexp.MustCompile(`^frontend \S+ from haproxytech$`).MatchString(f) {
			t.Errorf("%q does not use the haproxytech defaults section", f)
		}
	}
}
