package exportfmt

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

// Values chosen to break naive encoders: newlines (a PEM), quotes, commas,
// '=', '#', '$', backslashes, HTML characters, unicode.
var tricky = []Item{
	{Name: "PEM", Value: "-----BEGIN KEY-----\nAAAA\n-----END KEY-----\n"},
	{Name: "QUOTED", Value: `say "hi", a=b # not a comment $HOME \n <b>&`},
	{Name: "EMPTY", Value: ""},
	{Name: "UNICODE", Value: "naïve ✓"},
}

func mustEncode(t *testing.T, name string, items []Item) string {
	t.Helper()
	f, err := Lookup(name)
	if err != nil {
		t.Fatal(err)
	}
	b, err := f.Encode(items, "my app.env")
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return string(b)
}

func TestJSONRoundTrip(t *testing.T) {
	out := mustEncode(t, "json", tricky)
	var got map[string]string
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, out)
	}
	for _, it := range tricky {
		if got[it.Name] != it.Value {
			t.Errorf("%s: got %q want %q", it.Name, got[it.Name], it.Value)
		}
	}
	if strings.Index(out, "EMPTY") > strings.Index(out, "PEM") {
		t.Error("keys not sorted")
	}
}

func TestYAMLLinesAreJSONStrings(t *testing.T) {
	out := mustEncode(t, "yaml", tricky)
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != len(tricky) {
		t.Fatalf("want one line per secret, got %d:\n%s", len(lines), out)
	}
	got := map[string]string{}
	for _, l := range lines {
		qk, v, ok := strings.Cut(l, ": ")
		if !ok {
			t.Fatalf("bad line %q", l)
		}
		var k string
		if err := json.Unmarshal([]byte(qk), &k); err != nil {
			t.Fatalf("key %s is not quoted: %v", qk, err)
		}
		var s string
		if err := json.Unmarshal([]byte(v), &s); err != nil {
			t.Fatalf("%s: value is not a double-quoted scalar: %v", k, err)
		}
		got[k] = s
	}
	for _, it := range tricky {
		if got[it.Name] != it.Value {
			t.Errorf("%s: got %q want %q", it.Name, got[it.Name], it.Value)
		}
	}
}

func TestDockerRefusesMultiline(t *testing.T) {
	f, _ := Lookup("docker")
	if _, err := f.Encode(tricky, ""); err == nil || !strings.Contains(err.Error(), "PEM") {
		t.Fatalf("want refusal naming PEM, got %v", err)
	}
	out := mustEncode(t, "docker", []Item{{Name: "A", Value: `x "y" = z`}})
	if out != "A=x \"y\" = z\n" {
		t.Fatalf("docker must write the value literally, got %q", out)
	}
}

func TestK8sManifest(t *testing.T) {
	bin := Item{Name: "BLOB", Value: string([]byte{0x1f, 0x8b, 0xff, 0x00})}
	out := mustEncode(t, "k8s", append(tricky, bin))
	if !strings.Contains(out, "kind: Secret\n") || !strings.Contains(out, "  name: my-app-env\n") {
		t.Fatalf("bad header:\n%s", out)
	}
	for _, it := range append(tricky, bin) {
		want := "  \"" + it.Name + "\": \"" + base64.StdEncoding.EncodeToString([]byte(it.Value)) + "\"\n"
		if !strings.Contains(out, want) {
			t.Errorf("missing %s", it.Name)
		}
	}
}

func TestTextFormatsRefuseBinary(t *testing.T) {
	bin := []Item{{Name: "BLOB", Value: string([]byte{0xff, 0xfe})}}
	for _, f := range All() {
		if f.Binary || f.encode == nil {
			continue
		}
		if _, err := f.Encode(bin, ""); err == nil {
			t.Errorf("%s accepted binary data it would corrupt", f.Name)
		}
	}
}

func TestK8sName(t *testing.T) {
	for in, want := range map[string]string{"prod.env": "prod-env", "My_App": "my-app", "---": "sec-secrets", "": "sec-secrets"} {
		if got := K8sName(in); got != want {
			t.Errorf("K8sName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestUnknownFormat(t *testing.T) {
	if _, err := Lookup("xml"); err == nil || !strings.Contains(err.Error(), "k8s") {
		t.Fatalf("want error listing formats, got %v", err)
	}
}
