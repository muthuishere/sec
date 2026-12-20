// Package exportfmt reads and writes secrets in other tools' file formats:
// a flat JSON or YAML map (any script), a docker --env-file, a Kubernetes Secret manifest, and the CSV /
// JSON importers of password managers (Bitwarden, 1Password, KeePassXC).
//
// Every format here except Bitwarden's password-protected JSON is plaintext.
// The CLI only reaches these encoders through the owner-only `sec export
// --confirm` path (or --password for formats that have their own lock).
package exportfmt

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

// Item is one secret to write. Name is the bare NAME (A-Z, 0-9, _).
type Item struct {
	Name  string
	Value string
}

// Format describes one export format.
type Format struct {
	Name     string // value for --format
	For      string // who imports it (help text)
	Binary   bool   // can carry non-UTF-8 values (folder secrets)
	encode   func(items []Item, label string) ([]byte, error)
	decode   func(b []byte, password func() (string, error)) ([]Item, error)
	Password bool // has its own password-protected variant (--password)
	Titles   bool // names are human titles ("GitHub token"), always normalized on import
}

var formats = []Format{
	{Name: "env", For: ".env file (any dotenv loader, docker compose env_file)"},
	{Name: "json", For: `flat {"NAME":"value"} (an AWS Secrets Manager secret string, scripts)`, encode: encodeJSON, decode: decodeJSON},
	{Name: "yaml", For: "flat NAME: value map (Helm values, scripts)", encode: encodeYAML, decode: decodeYAML},
	{Name: "docker", For: "docker run --env-file (literal, one line per value; compose env_file parses quotes, use env there)", encode: encodeDocker, decode: decodeDocker},
	{Name: "k8s", For: "Kubernetes Secret manifest (kubectl apply -f)", Binary: true, encode: encodeK8s, decode: decodeK8s},
	{Name: "bitwarden", For: "Bitwarden import (.json); with --password: Bitwarden's password-protected .json", encode: encodeBitwarden, decode: decodeBitwarden, Password: true, Titles: true},
	{Name: "1password", For: "1Password CSV import (label the columns in its wizard)", encode: encode1Password, decode: decodeCSV, Titles: true},
	{Name: "keepassxc", For: "KeePassXC CSV import (map the columns in its preview)", encode: encodeKeePassXC, decode: decodeCSV, Titles: true},
}

// All lists the formats, for help text.
func All() []Format { return formats }

// Lookup finds a format by name.
func Lookup(name string) (Format, error) {
	for _, f := range formats {
		if f.Name == name {
			return f, nil
		}
	}
	names := make([]string, len(formats))
	for i, f := range formats {
		names[i] = f.Name
	}
	return Format{}, fmt.Errorf("unknown --format %q (one of: %s)", name, strings.Join(names, ", "))
}

// Encode writes items in format f. label names the export where a format
// needs one (the Kubernetes Secret's metadata.name, the password manager's
// folder or group). The env format is written by internal/envfile instead,
// because it merges into an existing file.
func (f Format) Encode(items []Item, label string) ([]byte, error) {
	if f.encode == nil {
		return nil, fmt.Errorf("format %s is written by the caller", f.Name)
	}
	items = sorted(items)
	if !f.Binary {
		for _, it := range items {
			if !utf8.ValidString(it.Value) {
				return nil, fmt.Errorf("%s holds binary data (a folder secret?); --format %s cannot carry it — use --format k8s, --password or --for", it.Name, f.Name)
			}
		}
	}
	return f.encode(items, label)
}

func sorted(items []Item) []Item {
	out := append([]Item(nil), items...)
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func encodeJSON(items []Item, _ string) ([]byte, error) {
	var b bytes.Buffer
	b.WriteString("{\n")
	for i, it := range items {
		k, _ := json.Marshal(it.Name)
		v, err := marshalString(it.Value)
		if err != nil {
			return nil, err
		}
		fmt.Fprintf(&b, "  %s: %s", k, v)
		if i < len(items)-1 {
			b.WriteString(",")
		}
		b.WriteString("\n")
	}
	b.WriteString("}\n")
	return b.Bytes(), nil
}

// YAML is a superset of JSON for double-quoted scalars, so a JSON-quoted
// string is always a valid, exact YAML string, newlines and all.
func encodeYAML(items []Item, _ string) ([]byte, error) {
	var b bytes.Buffer
	for _, it := range items {
		v, err := marshalString(it.Value)
		if err != nil {
			return nil, err
		}
		fmt.Fprintf(&b, "%q: %s\n", it.Name, v) // quoted key: NO / ON / NULL stay strings in YAML 1.1
	}
	return b.Bytes(), nil
}

// marshalString JSON-quotes without HTML escaping (<, >, & stay as is).
func marshalString(s string) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(s); err != nil {
		return nil, err
	}
	return bytes.TrimRight(b.Bytes(), "\n"), nil
}

// docker reads each line literally as NAME=value: no quotes, no escapes,
// no multi-line values. Refuse what it would silently mangle.
func encodeDocker(items []Item, _ string) ([]byte, error) {
	var b bytes.Buffer
	for _, it := range items {
		if strings.ContainsAny(it.Value, "\r\n") {
			return nil, fmt.Errorf("%s spans several lines; docker --env-file cannot hold that — use --format env, json or k8s", it.Name)
		}
		fmt.Fprintf(&b, "%s=%s\n", it.Name, it.Value)
	}
	return b.Bytes(), nil
}

var dns1123 = regexp.MustCompile(`[^a-z0-9-]+`)

// K8sName turns a label into a valid metadata.name (DNS-1123 subdomain label).
func K8sName(label string) string {
	n := dns1123.ReplaceAllString(strings.ToLower(label), "-")
	n = strings.Trim(n, "-")
	if len(n) > 63 {
		n = strings.Trim(n[:63], "-")
	}
	if n == "" {
		return "sec-secrets"
	}
	return n
}

func encodeK8s(items []Item, label string) ([]byte, error) {
	var b bytes.Buffer
	fmt.Fprintf(&b, "apiVersion: v1\nkind: Secret\nmetadata:\n  name: %s\ntype: Opaque\ndata:\n", K8sName(label))
	for _, it := range items {
		fmt.Fprintf(&b, "  %q: %q\n", it.Name, base64.StdEncoding.EncodeToString([]byte(it.Value))) // quoted: "" not null
	}
	return b.Bytes(), nil
}
