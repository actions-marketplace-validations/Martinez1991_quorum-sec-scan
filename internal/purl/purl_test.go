package purl

import "testing"

func TestBuild(t *testing.T) {
	cases := []struct{ typ, ns, name, ver, want string }{
		{"npm", "", "lodash", "4.17.11", "pkg:npm/lodash@4.17.11"},
		{"maven", "org.apache.logging.log4j", "log4j-core", "2.14.1", "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"},
		{"apk", "", "apk-tools", "", "pkg:apk/apk-tools"},
		{"npm", "", "", "1.0.0", ""}, // no name -> empty
	}
	for _, c := range cases {
		if got := Build(c.typ, c.ns, c.name, c.ver); got != c.want {
			t.Errorf("Build(%q,%q,%q,%q) = %q, want %q", c.typ, c.ns, c.name, c.ver, got, c.want)
		}
	}
}

func TestNameVersion(t *testing.T) {
	cases := []struct{ in, want string }{
		{"pkg:npm/lodash@4.17.11", "npm/lodash@4.17.11"},
		{"pkg:npm/lodash@4.17.11?arch=x86_64#sub", "npm/lodash@4.17.11"},
		{"pkg:NPM/LoDash@4.17.11", "npm/lodash@4.17.11"}, // lowercased
		{"", ""},
	}
	for _, c := range cases {
		if got := NameVersion(c.in); got != c.want {
			t.Errorf("NameVersion(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestName(t *testing.T) {
	cases := []struct{ in, want string }{
		{"pkg:npm/lodash@4.17.11", "lodash"},
		{"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", "log4j-core"},
		{"", ""},
	}
	for _, c := range cases {
		if got := Name(c.in); got != c.want {
			t.Errorf("Name(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}
