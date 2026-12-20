package exportfmt

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// Bitwarden's own AES-256-CBC-HMAC-SHA256 test vector, from
// bitwarden/sdk-internal crates/bitwarden-crypto/src/hazmat/symmetric_encryption/
// aes256_cbc_hmac_sha256_ae.rs. Proves the cipher and MAC layout match byte for byte.
func TestBitwardenCipherMatchesSDKVector(t *testing.T) {
	key := make([]byte, 64)
	for i := range key {
		key[i] = byte(i)
	}
	iv := []byte{216, 218, 36, 0, 196, 186, 150, 85, 49, 147, 110, 168, 185, 227, 42, 172}
	wantMAC := []byte{60, 78, 44, 111, 72, 233, 3, 6, 86, 250, 217, 242, 62, 229, 184, 221, 231, 150, 189, 44,
		99, 189, 220, 55, 196, 194, 101, 60, 102, 195, 149, 130}
	wantCT := []byte{234, 77, 16, 15, 189, 82, 36, 188, 182, 88, 64, 67, 145, 94, 30, 178, 36, 235, 130, 67,
		255, 207, 183, 168, 73, 231, 82, 122, 193, 139, 25, 129}
	ct, mac, err := bwSeal([]byte("Bitwarden SDK test vector"), key, iv)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ct, wantCT) || !bytes.Equal(mac, wantMAC) {
		t.Fatalf("cipher output differs from Bitwarden's vector")
	}
	b64 := base64.StdEncoding.EncodeToString
	plain, err := bwDecrypt("2."+b64(iv)+"|"+b64(wantCT)+"|"+b64(wantMAC), key)
	if err != nil || string(plain) != "Bitwarden SDK test vector" {
		t.Fatalf("decrypt vector: %q %v", plain, err)
	}
}

// Bitwarden's own KDF and stretch vectors, from bitwarden/sdk-internal
// crates/bitwarden-crypto/src/keys/kdf.rs (test_master_key_derive_pbkdf2,
// test_master_key_derive_argon2) and keys/utils.rs (test_stretch_kdf_key).
func TestBitwardenKeyDerivationMatchesSDKVectors(t *testing.T) {
	master, err := bwMaster("67t9b5g67$%Dh89n", "test_key", 0, 10000, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	wantMaster := []byte{31, 79, 104, 226, 150, 71, 177, 90, 194, 80, 172, 209, 17, 129, 132, 81, 138, 167,
		69, 167, 254, 149, 2, 27, 39, 197, 64, 42, 22, 195, 86, 75}
	if !bytes.Equal(master, wantMaster) {
		t.Fatalf("PBKDF2 key differs from Bitwarden's vector")
	}
	key, err := bwStretch(master)
	if err != nil {
		t.Fatal(err)
	}
	wantEnc := []byte{111, 31, 178, 45, 238, 152, 37, 114, 143, 215, 124, 83, 135, 173, 195, 23, 142,
		134, 120, 249, 61, 132, 163, 182, 113, 197, 189, 204, 188, 21, 237, 96}
	wantMac := []byte{221, 127, 206, 234, 101, 27, 202, 38, 86, 52, 34, 28, 78, 28, 185, 16, 48, 61, 127,
		166, 209, 247, 194, 87, 232, 26, 48, 85, 193, 249, 179, 155}
	if !bytes.Equal(key[:32], wantEnc) || !bytes.Equal(key[32:], wantMac) {
		t.Fatalf("stretched enc/mac keys differ from Bitwarden's vector")
	}
	argon, err := bwMaster("67t9b5g67$%Dh89n", "test_key", 1, 4, 32, 2)
	if err != nil {
		t.Fatal(err)
	}
	wantArgon := []byte{207, 240, 225, 177, 162, 19, 163, 76, 98, 106, 179, 175, 224, 9, 17, 240, 20, 147,
		237, 47, 246, 150, 141, 184, 62, 225, 131, 242, 51, 53, 225, 242}
	if !bytes.Equal(argon, wantArgon) {
		t.Fatalf("Argon2id key differs from Bitwarden's vector")
	}
}

func pw(s string) func() (string, error) { return func() (string, error) { return s, nil } }

func TestRoundTripEveryFormat(t *testing.T) {
	for _, f := range All() {
		if f.encode == nil || f.decode == nil {
			continue
		}
		items := append(append([]Item(nil), tricky...), Item{Name: "NO", Value: "yes"}, Item{Name: "ON", Value: "007"})
		if f.Name == "docker" {
			items = []Item{{Name: "A", Value: `x "y" = z # $HOME`}, {Name: "EMPTY", Value: ""}}
		}
		b, err := f.Encode(items, "prod")
		if err != nil {
			t.Fatalf("%s encode: %v", f.Name, err)
		}
		got, err := f.Decode(b, nil)
		if err != nil {
			t.Fatalf("%s decode: %v\n%s", f.Name, err, b)
		}
		want := map[string]string{}
		for _, it := range items {
			want[it.Name] = it.Value
		}
		// password managers drop empty entries: nothing to store
		if f.Name == "bitwarden" || f.Name == "1password" || f.Name == "keepassxc" {
			delete(want, "EMPTY")
		}
		if len(got) != len(want) {
			t.Fatalf("%s: got %d items, want %d: %+v", f.Name, len(got), len(want), got)
		}
		for _, it := range got {
			if want[it.Name] != it.Value {
				t.Errorf("%s %s: got %q want %q", f.Name, it.Name, it.Value, want[it.Name])
			}
		}
	}
}

func TestBitwardenPasswordRoundTrip(t *testing.T) {
	f, _ := Lookup("bitwarden")
	b, err := f.EncodeWithPassword(tricky, "prod", "correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if !IsBitwardenLocked(b) || bytes.Contains(b, []byte("BEGIN KEY")) || bytes.Contains(b, []byte("PEM")) {
		t.Fatal("locked file must not show names or values")
	}
	var head map[string]any
	if err := json.Unmarshal(b, &head); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"encrypted", "passwordProtected", "salt", "kdfType", "kdfIterations", "encKeyValidation_DO_NOT_EDIT", "data"} {
		if _, ok := head[k]; !ok {
			t.Errorf("missing Bitwarden field %s", k)
		}
	}
	if head["kdfIterations"].(float64) != BitwardenIterations {
		t.Errorf("kdfIterations = %v", head["kdfIterations"])
	}
	if _, err := f.Decode(b, pw("wrong password!")); !errors.Is(err, ErrWrongPassword) {
		t.Fatalf("wrong password: want ErrWrongPassword, got %v", err)
	}
	if _, err := f.Decode(b, nil); err == nil {
		t.Fatal("locked file opened without a password")
	}
	got, err := f.Decode(b, pw("correct horse battery"))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("got %+v", got)
	}
}

func TestBitwardenArgon2Opens(t *testing.T) {
	plain, _ := encodeBitwarden([]Item{{Name: "K", Value: "v"}}, "")
	salt := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef"))
	key, err := bwKey("argon password", salt, 1, 3, 16, 1)
	if err != nil {
		t.Fatal(err)
	}
	check, _ := bwEncrypt([]byte(uuid4()), key)
	data, _ := bwEncrypt(plain, key)
	b, _ := json.Marshal(bwLocked{Encrypted: true, PasswordProtected: true, Salt: salt, KdfType: 1,
		KdfIterations: 3, KdfMemory: 16, KdfParallelism: 1, EncKeyValidation: check, Data: data})
	f, _ := Lookup("bitwarden")
	got, err := f.Decode(b, pw("argon password"))
	if err != nil || len(got) != 1 || got[0].Value != "v" {
		t.Fatalf("argon2id export: %+v %v", got, err)
	}
}

func TestBitwardenRefusesAccountRestricted(t *testing.T) {
	f, _ := Lookup("bitwarden")
	_, err := f.Decode([]byte(`{"encrypted":true,"encKeyValidation_DO_NOT_EDIT":"2.x","data":"2.y"}`), pw("x"))
	if err == nil || !strings.Contains(err.Error(), "account restricted") {
		t.Fatalf("want account-restricted refusal, got %v", err)
	}
}

func TestBitwardenPicksSecureNotesAndHiddenFields(t *testing.T) {
	in := `{"encrypted":false,"folders":[],"items":[
	 {"type":2,"name":"tls cert","notes":"-----BEGIN-----\nx","secureNote":{"type":0}},
	 {"type":1,"name":"api","login":{"password":null},"fields":[{"name":"token","value":"t0k","type":1}]},
	 {"type":1,"name":"empty","login":{"password":""}}]}`
	f, _ := Lookup("bitwarden")
	got, err := f.Decode([]byte(in), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Value != "-----BEGIN-----\nx" || got[1].Value != "t0k" {
		t.Fatalf("got %+v", got)
	}
}

func TestCSVReadsOtherManagersExports(t *testing.T) {
	onepw := "\xef\xbb\xbfTitle,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes\r\nStripe key,,,sk_test_FAKE,,false,false,,\r\n"
	kp := "\"Group\",\"Title\",\"Username\",\"Password\",\"URL\",\"Notes\"\n\"Root\",\"db\",\"u\",\"p,w\"\"x\",\"\",\"\"\n"
	bw := "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n,,note,cert,\"line1\nline2\",,0,,,,\n"
	for _, c := range []struct{ in, name, val string }{
		{onepw, "Stripe key", "sk_test_FAKE"},
		{kp, "db", `p,w"x`},
		{bw, "cert", "line1\nline2"},
	} {
		got, err := decodeCSV([]byte(c.in), nil)
		if err != nil || len(got) != 1 || got[0].Name != c.name || got[0].Value != c.val {
			t.Errorf("%q: got %+v %v", c.name, got, err)
		}
	}
	if _, err := decodeCSV([]byte("a,b\n1,2\n"), nil); err == nil {
		t.Error("CSV without title/password columns accepted")
	}
}

func TestYAMLKeepsScalarsAsWritten(t *testing.T) {
	got, err := decodeYAML([]byte("PIN: 007\nON: yes\nEMPTY:\nPEM: |\n  a\n  b\n"), nil)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"PIN": "007", "ON": "yes", "EMPTY": "", "PEM": "a\nb\n"}
	for _, it := range got {
		if want[it.Name] != it.Value {
			t.Errorf("%s: got %q want %q", it.Name, it.Value, want[it.Name])
		}
	}
	if _, err := decodeYAML([]byte("A:\n  B: c\n"), nil); err == nil {
		t.Error("nested YAML accepted")
	}
}

func TestK8sStringData(t *testing.T) {
	got, err := decodeK8s([]byte("apiVersion: v1\nkind: Secret\nmetadata: {name: x}\ndata:\n  A: aGk=\nstringData:\n  B: plain\n"), nil)
	if err != nil || len(got) != 2 || got[0].Value != "hi" || got[1].Value != "plain" {
		t.Fatalf("got %+v %v", got, err)
	}
	if _, err := decodeK8s([]byte("kind: ConfigMap\n"), nil); err == nil {
		t.Error("ConfigMap accepted as a Secret")
	}
}

func TestNormalizeName(t *testing.T) {
	for in, want := range map[string]string{"GitHub token": "GITHUB_TOKEN", "db-url": "DB_URL", "2fa code": "_2FA_CODE", "  ": "", "a..b": "A_B"} {
		if got := NormalizeName(in); got != want {
			t.Errorf("NormalizeName(%q) = %q, want %q", in, got, want)
		}
	}
}
