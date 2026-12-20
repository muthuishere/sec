package exportfmt

// Bitwarden's JSON export, plain or "password protected", as written by
// bitwarden/clients (libs/tools/export-vault-core base-vault-export.service.ts)
// and the SDK (bitwarden-exporters encrypted_json.rs):
//
//	key   = PBKDF2-SHA256(password, salt, iterations, 32)      kdfType 0
//	      | Argon2id(password, SHA256(salt), t, m MiB, p, 32)  kdfType 1
//	        salt is the base64 STRING's bytes, not the decoded bytes
//	enc   = HKDF-Expand-SHA256(key, "enc", 32)
//	mac   = HKDF-Expand-SHA256(key, "mac", 32)
//	EncString "2.<iv>|<ct>|<mac>": AES-256-CBC/PKCS7, HMAC-SHA256(mac, iv||ct)
//	encKeyValidation_DO_NOT_EDIT = EncString of a random UUID
//	data                         = EncString of the plain JSON export

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/argon2"
)

// BitwardenIterations is the PBKDF2 work factor sec writes (Bitwarden's
// current default for new accounts).
const BitwardenIterations = 600_000

// ErrWrongPassword means the password does not open the file.
var ErrWrongPassword = errors.New("wrong password for this file")

type bwFolder struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type bwLogin struct {
	URIs     []any   `json:"uris"`
	Username *string `json:"username"`
	Password *string `json:"password"`
	TOTP     *string `json:"totp"`
}

type bwField struct {
	Name  string  `json:"name"`
	Value *string `json:"value"`
	Type  int     `json:"type"`
}

type bwItem struct {
	ID         string    `json:"id"`
	FolderID   *string   `json:"folderId"`
	Type       int       `json:"type"` // 1 login, 2 secure note
	Reprompt   int       `json:"reprompt"`
	Name       string    `json:"name"`
	Notes      *string   `json:"notes"`
	Favorite   bool      `json:"favorite"`
	Fields     []bwField `json:"fields"`
	Login      *bwLogin  `json:"login,omitempty"`
	SecureNote *struct {
		Type int `json:"type"`
	} `json:"secureNote,omitempty"`
	CollectionIDs []string `json:"collectionIds"`
}

type bwExport struct {
	Encrypted bool       `json:"encrypted"`
	Folders   []bwFolder `json:"folders"`
	Items     []bwItem   `json:"items"`
}

type bwLocked struct {
	Encrypted         bool   `json:"encrypted"`
	PasswordProtected bool   `json:"passwordProtected"`
	Salt              string `json:"salt"`
	KdfType           int    `json:"kdfType"`
	KdfIterations     int    `json:"kdfIterations"`
	KdfMemory         int    `json:"kdfMemory,omitempty"`
	KdfParallelism    int    `json:"kdfParallelism,omitempty"`
	EncKeyValidation  string `json:"encKeyValidation_DO_NOT_EDIT"`
	Data              string `json:"data"`
}

func uuid4() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

func strp(s string) *string { return &s }

// Each secret becomes a Login whose password is the value — the field
// Bitwarden shows masked with a copy button. The folder is named after the
// export so the imported items stay together.
func encodeBitwarden(items []Item, label string) ([]byte, error) {
	folder := bwFolder{ID: uuid4(), Name: folderName(label)}
	out := bwExport{Folders: []bwFolder{folder}, Items: []bwItem{}}
	for _, it := range items {
		out.Items = append(out.Items, bwItem{
			ID: uuid4(), FolderID: strp(folder.ID), Type: 1, Name: it.Name,
			Fields: []bwField{},
			Login:  &bwLogin{URIs: []any{}, Password: strp(it.Value)},
		})
	}
	return marshalIndent(out)
}

func folderName(label string) string {
	if label == "" {
		return "sec"
	}
	return "sec " + label
}

func marshalIndent(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	err := enc.Encode(v)
	return b.Bytes(), err
}

// EncodeWithPassword writes the format's own password-protected form.
func (f Format) EncodeWithPassword(items []Item, label, password string) ([]byte, error) {
	if !f.Password {
		return nil, fmt.Errorf("--format %s has no password-protected form", f.Name)
	}
	if strings.TrimSpace(password) == "" {
		return nil, errors.New("a password is required")
	}
	plain, err := f.Encode(items, label)
	if err != nil {
		return nil, err
	}
	return bitwardenLock(plain, password, BitwardenIterations)
}

func bitwardenLock(plain []byte, password string, iterations int) ([]byte, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return nil, err
	}
	salt := base64.StdEncoding.EncodeToString(raw[:])
	key, err := bwKey(password, salt, 0, iterations, 0, 0)
	if err != nil {
		return nil, err
	}
	check, err := bwEncrypt([]byte(uuid4()), key)
	if err != nil {
		return nil, err
	}
	data, err := bwEncrypt(plain, key)
	if err != nil {
		return nil, err
	}
	return marshalIndent(bwLocked{
		Encrypted: true, PasswordProtected: true, Salt: salt,
		KdfType: 0, KdfIterations: iterations,
		EncKeyValidation: check, Data: data,
	})
}

// bwKey derives the 64-byte enc||mac key for a password-protected export.
func bwKey(password, salt string, kdfType, iterations, memoryMiB, parallelism int) ([]byte, error) {
	master, err := bwMaster(password, salt, kdfType, iterations, memoryMiB, parallelism)
	if err != nil {
		return nil, err
	}
	return bwStretch(master)
}

// bwMaster is the 32-byte KDF output (Bitwarden's KdfDerivedKeyMaterial).
func bwMaster(password, salt string, kdfType, iterations, memoryMiB, parallelism int) ([]byte, error) {
	var master []byte
	switch kdfType {
	case 0:
		if iterations < 5000 || iterations > 10_000_000 {
			return nil, fmt.Errorf("unsupported PBKDF2 iterations %d", iterations)
		}
		k, err := pbkdf2.Key(sha256.New, password, []byte(salt), iterations, 32)
		if err != nil {
			return nil, err
		}
		master = k
	case 1:
		if iterations < 2 || iterations > 100 || memoryMiB < 16 || memoryMiB > 1024 || parallelism < 1 || parallelism > 16 {
			return nil, fmt.Errorf("unsupported Argon2id settings (t=%d m=%dMiB p=%d)", iterations, memoryMiB, parallelism)
		}
		s := sha256.Sum256([]byte(salt))
		master = argon2.IDKey([]byte(password), s[:], uint32(iterations), uint32(memoryMiB*1024), uint8(parallelism), 32)
	default:
		return nil, fmt.Errorf("unsupported kdfType %d", kdfType)
	}
	return master, nil
}

// bwStretch splits a 32-byte key into enc||mac (Bitwarden's stretch_key).
func bwStretch(master []byte) ([]byte, error) {
	enc, err := hkdf.Expand(sha256.New, master, "enc", 32)
	if err != nil {
		return nil, err
	}
	mac, err := hkdf.Expand(sha256.New, master, "mac", 32)
	if err != nil {
		return nil, err
	}
	return append(enc, mac...), nil
}

func bwEncrypt(plain, key []byte) (string, error) {
	iv := make([]byte, aes.BlockSize)
	if _, err := rand.Read(iv); err != nil {
		return "", err
	}
	ct, mac, err := bwSeal(plain, key, iv)
	if err != nil {
		return "", err
	}
	b64 := base64.StdEncoding.EncodeToString
	return "2." + b64(iv) + "|" + b64(ct) + "|" + b64(mac), nil
}

// bwSeal is AES-256-CBC (PKCS7) then HMAC-SHA256 over iv||ciphertext.
func bwSeal(plain, key, iv []byte) (ct, mac []byte, err error) {
	block, err := aes.NewCipher(key[:32])
	if err != nil {
		return nil, nil, err
	}
	pad := aes.BlockSize - len(plain)%aes.BlockSize
	buf := append(append([]byte(nil), plain...), bytes.Repeat([]byte{byte(pad)}, pad)...)
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(buf, buf)
	h := hmac.New(sha256.New, key[32:])
	h.Write(iv)
	h.Write(buf)
	return buf, h.Sum(nil), nil
}

func bwDecrypt(s string, key []byte) ([]byte, error) {
	body, ok := strings.CutPrefix(s, "2.")
	if !ok {
		return nil, fmt.Errorf("unsupported Bitwarden encryption type (want 2.)")
	}
	parts := strings.Split(body, "|")
	if len(parts) != 3 {
		return nil, errors.New("malformed Bitwarden encrypted string")
	}
	var raw [3][]byte
	for i, p := range parts {
		b, err := base64.StdEncoding.DecodeString(p)
		if err != nil {
			return nil, errors.New("malformed Bitwarden encrypted string")
		}
		raw[i] = b
	}
	iv, ct, mac := raw[0], raw[1], raw[2]
	h := hmac.New(sha256.New, key[32:])
	h.Write(iv)
	h.Write(ct)
	if !hmac.Equal(h.Sum(nil), mac) {
		return nil, ErrWrongPassword
	}
	if len(iv) != aes.BlockSize || len(ct) == 0 || len(ct)%aes.BlockSize != 0 {
		return nil, errors.New("malformed Bitwarden ciphertext")
	}
	block, err := aes.NewCipher(key[:32])
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(ct))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(out, ct)
	pad := int(out[len(out)-1])
	if pad < 1 || pad > aes.BlockSize || !bytes.Equal(out[len(out)-pad:], bytes.Repeat([]byte{byte(pad)}, pad)) {
		return nil, errors.New("bad padding in Bitwarden ciphertext")
	}
	return out[:len(out)-pad], nil
}

// IsBitwardenLocked reports a password-protected Bitwarden export.
func IsBitwardenLocked(b []byte) bool {
	var l bwLocked
	return json.Unmarshal(b, &l) == nil && l.Encrypted && l.PasswordProtected && l.Data != ""
}

func decodeBitwarden(b []byte, password func() (string, error)) ([]Item, error) {
	var head struct {
		Encrypted         bool `json:"encrypted"`
		PasswordProtected bool `json:"passwordProtected"`
	}
	if err := json.Unmarshal(b, &head); err != nil {
		return nil, fmt.Errorf("not a Bitwarden JSON export: %v", err)
	}
	if head.Encrypted && !head.PasswordProtected {
		return nil, errors.New("this Bitwarden export is \"account restricted\" (only your Bitwarden account opens it) — export again as \"password protected\" or plain .json")
	}
	if head.Encrypted {
		var l bwLocked
		if err := json.Unmarshal(b, &l); err != nil {
			return nil, err
		}
		if password == nil {
			return nil, errors.New("this Bitwarden export is password protected")
		}
		pw, err := password()
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(pw) == "" {
			return nil, errors.New("a password is required")
		}
		key, err := bwKey(pw, l.Salt, l.KdfType, l.KdfIterations, l.KdfMemory, l.KdfParallelism)
		if err != nil {
			return nil, err
		}
		if _, err := bwDecrypt(l.EncKeyValidation, key); err != nil {
			return nil, ErrWrongPassword
		}
		if b, err = bwDecrypt(l.Data, key); err != nil {
			return nil, err
		}
	}
	var ex bwExport
	if err := json.Unmarshal(b, &ex); err != nil {
		return nil, fmt.Errorf("not a Bitwarden JSON export: %v", err)
	}
	var out []Item
	for _, it := range ex.Items {
		if v, ok := bwValue(it); ok {
			out = append(out, Item{Name: it.Name, Value: v})
		}
	}
	return out, nil
}

// bwValue picks the secret of an item: the login password, else the first
// hidden custom field, else the notes (a secure note).
func bwValue(it bwItem) (string, bool) {
	if it.Login != nil && it.Login.Password != nil && *it.Login.Password != "" {
		return *it.Login.Password, true
	}
	for _, f := range it.Fields {
		if f.Type == 1 && f.Value != nil && *f.Value != "" {
			return *f.Value, true
		}
	}
	if it.Notes != nil && *it.Notes != "" {
		return *it.Notes, true
	}
	return "", false
}
