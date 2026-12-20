package exportfmt

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Decode reads a file written by another tool in format f. password is
// asked only when the file is locked (Bitwarden password-protected JSON).
// Names come back as the tool had them; NormalizeName turns them into sec
// names.
func (f Format) Decode(b []byte, password func() (string, error)) ([]Item, error) {
	if f.decode == nil {
		return nil, fmt.Errorf("format %s is read by the caller", f.Name)
	}
	return f.decode(b, password)
}

var nonName = regexp.MustCompile(`[^A-Z0-9_]+`)

// NormalizeName makes a sec NAME from another tool's name: "GitHub token"
// and "github-token" both become GITHUB_TOKEN. Empty means unusable.
func NormalizeName(s string) string {
	n := nonName.ReplaceAllString(strings.ToUpper(strings.TrimSpace(s)), "_")
	n = strings.Trim(regexp.MustCompile(`_+`).ReplaceAllString(n, "_"), "_")
	if n != "" && n[0] >= '0' && n[0] <= '9' {
		n = "_" + n
	}
	return n
}

func decodeJSON(b []byte, _ func() (string, error)) ([]Item, error) {
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("want a flat JSON object {\"NAME\":\"value\"}: %v", err)
	}
	return flatMap(m)
}

func flatMap(m map[string]any) ([]Item, error) {
	var out []Item
	for k, v := range m {
		switch t := v.(type) {
		case string:
			out = append(out, Item{Name: k, Value: t})
		case nil:
			out = append(out, Item{Name: k, Value: ""})
		case bool, float64, int, int64, uint64:
			out = append(out, Item{Name: k, Value: fmt.Sprint(t)})
		case json.Number:
			out = append(out, Item{Name: k, Value: t.String()})
		default:
			return nil, fmt.Errorf("%s is nested (%T); only a flat NAME: value map can be imported", k, v)
		}
	}
	return sorted(out), nil
}

func decodeYAML(b []byte, _ func() (string, error)) ([]Item, error) {
	// A node keeps scalars as written: 007 stays "007", not the number 7.
	var doc yaml.Node
	if err := yaml.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("want a flat YAML map NAME: value: %v", err)
	}
	if len(doc.Content) == 0 {
		return nil, nil
	}
	m := doc.Content[0]
	if m.Kind != yaml.MappingNode {
		return nil, errors.New("want a flat YAML map NAME: value")
	}
	var out []Item
	for i := 0; i+1 < len(m.Content); i += 2 {
		k, v := m.Content[i], m.Content[i+1]
		if v.Kind != yaml.ScalarNode {
			return nil, fmt.Errorf("%s is nested; only a flat NAME: value map can be imported", k.Value)
		}
		val := v.Value
		if v.Tag == "!!null" {
			val = ""
		}
		out = append(out, Item{Name: k.Value, Value: val})
	}
	return sorted(out), nil
}

func decodeDocker(b []byte, _ func() (string, error)) ([]Item, error) {
	var out []Item
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		if strings.TrimSpace(line) == "" || strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue // a bare NAME means "pass through from the host env" — no value here
		}
		out = append(out, Item{Name: strings.TrimSpace(k), Value: v})
	}
	return sorted(out), sc.Err()
}

func decodeK8s(b []byte, _ func() (string, error)) ([]Item, error) {
	var s struct {
		Kind       string            `yaml:"kind"`
		Data       map[string]string `yaml:"data"`
		StringData map[string]string `yaml:"stringData"`
	}
	if err := yaml.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("want one Kubernetes Secret manifest: %v", err)
	}
	if s.Kind != "Secret" {
		return nil, fmt.Errorf("want kind: Secret, got %q", s.Kind)
	}
	vals := map[string]string{}
	for k, v := range s.Data {
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(v))
		if err != nil {
			return nil, fmt.Errorf("data.%s is not base64: %v", k, err)
		}
		vals[k] = string(raw)
	}
	for k, v := range s.StringData { // stringData wins, as in the API server
		vals[k] = v
	}
	var out []Item
	for k, v := range vals {
		out = append(out, Item{Name: k, Value: v})
	}
	return sorted(out), nil
}

// CSV ------------------------------------------------------------------

func writeCSV(header []string, rows [][]string) ([]byte, error) {
	var b bytes.Buffer
	w := csv.NewWriter(&b)
	if err := w.Write(header); err != nil {
		return nil, err
	}
	if err := w.WriteAll(rows); err != nil {
		return nil, err
	}
	return b.Bytes(), w.Error()
}

// 1Password's CSV importer asks you to label each column; this order is the
// common Title, Website, Username, Password, Notes.
func encode1Password(items []Item, _ string) ([]byte, error) {
	rows := make([][]string, 0, len(items))
	for _, it := range items {
		rows = append(rows, []string{it.Name, "", "", it.Value, ""})
	}
	return writeCSV([]string{"Title", "Website", "Username", "Password", "Notes"}, rows)
}

// KeePassXC writes and reads Group, Title, Username, Password, URL, Notes.
func encodeKeePassXC(items []Item, label string) ([]byte, error) {
	rows := make([][]string, 0, len(items))
	for _, it := range items {
		rows = append(rows, []string{folderName(label), it.Name, "", it.Value, "", ""})
	}
	return writeCSV([]string{"Group", "Title", "Username", "Password", "URL", "Notes"}, rows)
}

// decodeCSV reads a password manager's CSV export by its header: the name
// from title/name, the value from password (else notes). It covers 1Password,
// KeePassXC and Bitwarden CSV exports.
func decodeCSV(b []byte, _ func() (string, error)) ([]Item, error) {
	b = bytes.TrimPrefix(b, []byte("\xef\xbb\xbf")) // UTF-8 BOM
	r := csv.NewReader(bytes.NewReader(b))
	r.FieldsPerRecord = -1
	recs, err := r.ReadAll()
	if err != nil {
		return nil, fmt.Errorf("not a CSV file: %v", err)
	}
	if len(recs) == 0 {
		return nil, nil
	}
	col := map[string]int{}
	for i, h := range recs[0] {
		col[strings.ToLower(strings.TrimSpace(h))] = i
	}
	pick := func(names ...string) int {
		for _, n := range names {
			if i, ok := col[n]; ok {
				return i
			}
		}
		return -1
	}
	nameCol := pick("title", "name")
	pwCol := pick("password", "login_password")
	notesCol := pick("notes", "note")
	if nameCol < 0 || (pwCol < 0 && notesCol < 0) {
		return nil, fmt.Errorf("CSV header needs a Title (or name) column and a Password or Notes column, got %v", recs[0])
	}
	get := func(rec []string, i int) string {
		if i < 0 || i >= len(rec) {
			return ""
		}
		return rec[i]
	}
	var out []Item
	for _, rec := range recs[1:] {
		v := get(rec, pwCol)
		if v == "" {
			v = get(rec, notesCol)
		}
		if v == "" {
			continue
		}
		out = append(out, Item{Name: get(rec, nameCol), Value: v})
	}
	return out, nil
}
