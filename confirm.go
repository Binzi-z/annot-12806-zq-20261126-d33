package main

// confirm.go — 合成身份、真实控制根、许可与双向确认的绑定/校验。
//
// 每个确认（旧组织 withdraw / 新组织 accept）显式绑定：
//   * 旧许可与新许可各自的 编号+版本+正文摘要（LicenseRef）
//   * 目标权限指纹（对 org|perm|epoch|root 求 SHA-256）
//   * 身份代（由哪一个身份代签署）
//   * 真实控制根（必须在 RootRegistry 登记，且签名公钥是该根成员）
//
// 独立双人审批：
//   * 两个根必须不同——根相同直接拒绝，且先于其余逐侧检查；
//   * 两个签名公钥必须不同；
//   * 两侧绑定的旧许可/新许可/权限指纹必须一致。

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
)

func hashHex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func shortHash(s string) string { return hashHex([]byte(s))[:16] }

// ---------- 合成身份（仅离线模拟用） ----------

type Principal struct {
	Name string
	Pub  ed25519.PublicKey
	Priv ed25519.PrivateKey
}

// SyntheticPrincipal 由名字确定性派生密钥，输入全部为合成数据。
func SyntheticPrincipal(name string) Principal {
	seed := sha256.Sum256([]byte("synthetic-ed25519|" + name))
	priv := ed25519.NewKeyFromSeed(seed[:])
	return Principal{Name: name, Pub: priv.Public().(ed25519.PublicKey), Priv: priv}
}

func (p Principal) keyID() string { return hex.EncodeToString(p.Pub) }

// ---------- 真实控制根 ----------

type Root struct {
	ID      string
	Org     string
	Members map[string]ed25519.PublicKey // keyID -> pub
}

type RootRegistry struct{ roots map[string]*Root }

func NewRootRegistry() *RootRegistry { return &RootRegistry{roots: map[string]*Root{}} }

func (r *RootRegistry) AddRoot(id, org string, principals ...Principal) {
	root := &Root{ID: id, Org: org, Members: map[string]ed25519.PublicKey{}}
	for _, p := range principals {
		root.Members[p.keyID()] = append(ed25519.PublicKey(nil), p.Pub...)
	}
	r.roots[id] = root
}

func (r *RootRegistry) Root(id string) (*Root, bool) {
	x, ok := r.roots[id]
	return x, ok
}

func (r *RootRegistry) IsMember(rootID, keyID string, pub ed25519.PublicKey) bool {
	root, ok := r.roots[rootID]
	if !ok {
		return false
	}
	want, ok := root.Members[keyID]
	return ok && bytes.Equal(want, pub)
}

// ---------- 许可 ----------

type LicenseRef struct {
	ID      string `json:"id"`
	Version int    `json:"version"`
	Digest  string `json:"digest"`
}

func (l LicenseRef) Header() string {
	return fmt.Sprintf("%s@v%d#%s", l.ID, l.Version, l.Digest)
}

func (l LicenseRef) same(o LicenseRef) bool {
	return l.ID == o.ID && l.Version == o.Version && l.Digest == o.Digest
}

// License 是许可正文。旧版同号（同 ID、不同 Version）是合法换版；
// 同号同版但摘要不同即篡改，必须拒绝。
type License struct {
	ID      string      `json:"id"`
	Version int         `json:"version"`
	Holder  string      `json:"holder"`
	Perm    string      `json:"perm"`
	Epoch   int         `json:"epoch"`
	Root    string      `json:"root"`
	Parent  *LicenseRef `json:"parent,omitempty"`
}

func licenseDigest(l License) string {
	b, _ := json.Marshal(l)
	return hashHex(b)
}

func (l License) Ref() LicenseRef {
	return LicenseRef{ID: l.ID, Version: l.Version, Digest: licenseDigest(l)}
}

// Permission 是目标权限；指纹把组织、权限名、身份代、根一起绑定。
type Permission struct {
	Org   string `json:"org"`
	Perm  string `json:"perm"`
	Epoch int    `json:"epoch"`
	Root  string `json:"root"`
}

func (p Permission) Fingerprint() string {
	b, _ := json.Marshal(p)
	return hashHex(b)
}

// ---------- 确认 ----------

type Attestation struct {
	Kind          string     `json:"kind"` // withdraw | accept
	Org           string     `json:"org"`
	PrevLicense   LicenseRef `json:"prev_license"`
	NewLicense    LicenseRef `json:"new_license"`
	PrevEpoch     int        `json:"prev_epoch"`
	Target        Permission `json:"target"`
	IdentityEpoch int        `json:"identity_epoch"`
	RootID        string     `json:"root_id"`
	KeyID         string     `json:"key_id"`
	Sig           string     `json:"sig"`
}

func (a Attestation) signingBytes() []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "kind=%s|org=%s|prev=%s|new=%s|prev_epoch=%d|",
		a.Kind, a.Org, a.PrevLicense.Header(), a.NewLicense.Header(), a.PrevEpoch)
	fmt.Fprintf(&b, "target=%s|finger=%s|ident_epoch=%d|root=%s|key=%s",
		a.Target.Perm, a.Target.Fingerprint(), a.IdentityEpoch, a.RootID, a.KeyID)
	return b.Bytes()
}

func SignAttestation(a Attestation, priv ed25519.PrivateKey) Attestation {
	a.Sig = hex.EncodeToString(ed25519.Sign(priv, a.signingBytes()))
	return a
}

type ApprovalError struct {
	Code string
	Msg  string
}

func (e *ApprovalError) Error() string { return e.Code + ": " + e.Msg }

// VerifyPair 是独立双人审批的唯一入口。
func VerifyPair(reg *RootRegistry, from, to Attestation, prev LicenseRef, prevEpoch int) error {
	fail := func(code, format string, args ...any) error {
		return &ApprovalError{Code: code, Msg: fmt.Sprintf(format, args...)}
	}

	if from.Kind != "withdraw" || to.Kind != "accept" {
		return fail("E_KIND", "期望 withdraw + accept，得到 %s + %s", from.Kind, to.Kind)
	}
	if from.Org != OrgOld || to.Org != OrgNew {
		return fail("E_ORG", "确认归属错误: %s / %s", from.Org, to.Org)
	}
	if from.IdentityEpoch < 1 || to.IdentityEpoch < 1 {
		return fail("E_EPOCH", "身份代非法: %d / %d", from.IdentityEpoch, to.IdentityEpoch)
	}
	if prevEpoch < 1 {
		return fail("E_PREV_EPOCH", "旧许可身份代非法: %d", prevEpoch)
	}

	// 独立双人：根不同、公钥不同。根相同在逐侧校验之前就拒绝，
	// 这样即使有人伪造了自洽的签名，也无法把“同一根”洗成独立审批。
	if from.RootID == to.RootID {
		return fail("E_SAME_ROOT", "两个确认使用同一个根 %q：根相同不能满足独立双人审批", from.RootID)
	}
	if from.KeyID == to.KeyID {
		return fail("E_SAME_KEY", "两个确认由同一公钥签署，不满足独立双人审批")
	}

	checkSide := func(side string, wantOrg string, a Attestation) error {
		root, ok := reg.Root(a.RootID)
		if !ok {
			return fail("E_ROOT_UNKNOWN", "%s 的根 %q 不在登记表", side, a.RootID)
		}
		if root.Org != wantOrg || a.Org != wantOrg {
			return fail("E_ROOT_ORG", "%s 的根 %q 属于 %q，期望 %q", side, a.RootID, root.Org, wantOrg)
		}
		pub, err := hex.DecodeString(a.KeyID)
		if err != nil || len(pub) != ed25519.PublicKeySize {
			return fail("E_KEY", "%s 的 keyID 非法", side)
		}
		if !reg.IsMember(a.RootID, a.KeyID, ed25519.PublicKey(pub)) {
			return fail("E_ROOT_MEMBER", "%s 的签名者不在根 %q 的成员表", side, a.RootID)
		}
		sig, err := hex.DecodeString(a.Sig)
		if err != nil || !ed25519.Verify(pub, a.signingBytes(), sig) {
			return fail("E_SIG", "%s 的签名校验失败", side)
		}
		return nil
	}
	if err := checkSide("withdraw", OrgOld, from); err != nil {
		return err
	}
	if err := checkSide("accept", OrgNew, to); err != nil {
		return err
	}

	// 绑定一致性
	// 先精确识别“旧版同号异摘要”：编号、版本都相同，摘要不同。
	if from.PrevLicense.ID == prev.ID && from.PrevLicense.Version == prev.Version && from.PrevLicense.Digest != prev.Digest {
		return fail("E_SAME_NUMBER_DIFF_DIGEST", "确认绑定的旧许可与真实摘要不同：%s vs %s",
			from.PrevLicense.Header(), prev.Header())
	}
	if to.PrevLicense.ID == prev.ID && to.PrevLicense.Version == prev.Version && to.PrevLicense.Digest != prev.Digest {
		return fail("E_SAME_NUMBER_DIFF_DIGEST", "确认绑定的旧许可与真实摘要不同：%s vs %s",
			to.PrevLicense.Header(), prev.Header())
	}
	if !from.PrevLicense.same(prev) || !to.PrevLicense.same(prev) {
		return fail("E_PREV_LICENSE", "确认绑定的旧许可与目标不一致: %s / %s vs %s",
			from.PrevLicense.Header(), to.PrevLicense.Header(), prev.Header())
	}
	if from.PrevEpoch != prevEpoch {
		return fail("E_PREV_EPOCH", "旧组织确认绑定身份代 %d，期望 %d", from.PrevEpoch, prevEpoch)
	}
	if !from.NewLicense.same(to.NewLicense) {
		return fail("E_NEW_LICENSE", "两个确认绑定的新许可不一致")
	}
	if from.Target != to.Target {
		return fail("E_PERM_FINGER", "目标权限不一致: %s vs %s",
			from.Target.Fingerprint(), to.Target.Fingerprint())
	}
	// 目标权限必须属于新组织，且由新确认的根控制。
	if from.Target.Org != OrgNew || from.Target.Root != to.RootID {
		return fail("E_TARGET_ROOT", "目标权限的组织/控制根与承接方不符")
	}
	// 身份代：旧确认绑定旧代，新确认绑定新代；新代必须严格推进。
	if from.IdentityEpoch != prevEpoch {
		return fail("E_OLD_IDENT_EPOCH", "旧确认身份代 %d，期望 %d", from.IdentityEpoch, prevEpoch)
	}
	if to.IdentityEpoch != to.Target.Epoch {
		return fail("E_NEW_IDENT_EPOCH", "新确认身份代 %d 与目标代 %d 不一致", to.IdentityEpoch, to.Target.Epoch)
	}
	if to.Target.Epoch <= prevEpoch {
		return fail("E_GEN_ADVANCE", "新身份代 %d 未严格推进（旧代 %d）", to.Target.Epoch, prevEpoch)
	}
	// 同号换版：版本必须严格递增；异号换新许可。
	if from.NewLicense.ID == prev.ID && from.NewLicense.Version <= prev.Version {
		return fail("E_VERSION", "新许可与旧许可同号但版本 %d 未递增（旧 %d）",
			from.NewLicense.Version, prev.Version)
	}
	return nil
}

func (p Permission) sameIdentity(o Permission) bool {
	return p.Perm == o.Perm && p.Epoch == o.Epoch
}

// ValidateAccept 单独校验新组织那一半（用于“丢回应后重放”场景）。
func ValidateAccept(reg *RootRegistry, a Attestation) error {
	if a.Kind != "accept" || a.Org != OrgNew {
		return errors.New("not a new-org accept attestation")
	}
	root, ok := reg.Root(a.RootID)
	if !ok || root.Org != OrgNew {
		return errors.New("accept root invalid")
	}
	pub, err := hex.DecodeString(a.KeyID)
	if err != nil || !reg.IsMember(a.RootID, a.KeyID, ed25519.PublicKey(pub)) {
		return errors.New("accept signer not in root")
	}
	sig, err := hex.DecodeString(a.Sig)
	if err != nil || !ed25519.Verify(pub, a.signingBytes(), sig) {
		return errors.New("accept signature invalid")
	}
	return nil
}
