package main

// ledger.go — 两组织状态、两代许可、交接承诺与撤销承诺、可见性。
//
// 承诺的唯一判据：对应的核准文件是否已经原子落盘（rename 成功）。
//
// 每个承诺在同一个临界区里完成两步：
//   1. 从持久化的 clock/seq 分配一个单调序号；
//   2. 原子写入以编号命名的核准文件。
// 两步在 s.mu 内连续完成，没有第三个写者能插到中间，所以“序号顺序”就是
// “核准文件真正落盘的顺序”。处理日志是独立证据，由调用方在提交之后追加
// （AppendEvidence），因此日志顺序可以与落盘顺序不同 —— 这正是它不能
// 拿来裁决的原因。
//
// 语义：
//   * 交接提交把新组织自己签发的独立许可落盘，编号相同、版本递增（合法
//     换版）；旧许可只是被双人确认绑定的来源，不是新许可的密码学父节点。
//     所以旧许可随后被撤销，不会追溯撤销已经落盘的新许可。
//   * 撤销只关闭旧许可。两侧都落盘后，最终可见性恒为 old=false,new=true，
//     与先后无关；先后只决定中途崩溃时停在哪个中间态。

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
)

const (
	OrgOld   = "old"
	OrgNew   = "new"
	PermName = "ops:handover"
)

var (
	ErrTargetMismatch = errors.New("E_TARGET_MISMATCH: 目标与真实旧许可的编号/版本/摘要不一致")
	ErrConflict       = errors.New("E_CONFLICT: 同一编号已存在不同摘要的核准文件（同号异摘要）")
)

// Handover 是新组织“同意接手”的交接提交承诺。
type Handover struct {
	Seq       int64       `json:"seq"`
	CommitID  string      `json:"commit_id"`
	Grant     License     `json:"grant"` // 新许可正文（独立签发，版本递增）
	Prev      LicenseRef  `json:"prev"`  // 绑定的旧许可
	PrevEpoch int         `json:"prev_epoch"`
	Target    Permission  `json:"target"`
	From      Attestation `json:"from"` // 旧组织撤回确认
	To        Attestation `json:"to"`   // 新组织接手确认
	Hash      string      `json:"hash"`
}

// Revocation 是旧组织“撤回权限”的撤销承诺。
type Revocation struct {
	Seq       int64       `json:"seq"`
	RevokeID  string      `json:"revoke_id"`
	Target    LicenseRef  `json:"target"` // 被撤回的旧许可
	PrevEpoch int         `json:"prev_epoch"`
	From      Attestation `json:"from"`
	To        Attestation `json:"to"`
	Hash      string      `json:"hash"`
}

// contentHash 不含 Seq/自身 Hash：重试同内容得到相同摘要；同编号不同正文
// 得到不同摘要，重试/加载时即报同号异摘要。
func (h *Handover) contentHash() string {
	c := *h
	c.Hash, c.Seq = "", 0
	return hashHex(mustJSON(c))
}

func (r *Revocation) contentHash() string {
	c := *r
	c.Hash, c.Seq = "", 0
	return hashHex(mustJSON(c))
}

// sameNumberDifferentDigest 精确描述“旧版同号异摘要”。
func sameNumberDifferentDigest(a, b LicenseRef) bool {
	return a.ID == b.ID && a.Version == b.Version && a.Digest != b.Digest
}

// ---- 存储 ----

type Store struct {
	mu    sync.Mutex
	dir   string
	crash *crashEnv
	reg   *RootRegistry // 设置后，任何承诺前必须通过双向确认校验

	original    *License
	handovers   map[string]*Handover
	revocations map[string]*Revocation
	maxSeq      int64
	logSeq      int64
}

func NewStore(dir string, crash *crashEnv) *Store {
	return &Store{
		dir:         dir,
		crash:       crash,
		handovers:   map[string]*Handover{},
		revocations: map[string]*Revocation{},
	}
}

// WithRegistry 让 Store 在承诺前自行校验双向确认，调用方无法绕过。
func (s *Store) WithRegistry(reg *RootRegistry) *Store {
	s.reg = reg
	return s
}

func (s *Store) Dir() string { return s.dir }

func (s *Store) path(parts ...string) string {
	return filepath.Join(append([]string{s.dir}, parts...)...)
}

func (s *Store) seqClockPath() string { return s.path("clock", "seq") }
func (s *Store) logClockPath() string { return s.path("clock", "log") }
func (s *Store) originalPath() string { return s.path("org-old", "perm-old.json") }
func (s *Store) CommitPath(id string) string {
	return s.path("commits", id+".json")
}
func (s *Store) RevokePath(id string) string {
	return s.path("revokes", id+".json")
}
func (s *Store) logPath(org string) string { return s.path("logs", org+".log") }

func readCounter(path string) (int64, bool, error) {
	b, ok, err := readMaybe(path)
	if err != nil || !ok {
		return 0, false, err
	}
	var v int64
	if _, err := fmt.Sscanf(trimSpace(string(b)), "%d", &v); err != nil {
		return 0, false, fmt.Errorf("%s 内容非法: %w", filepath.Base(path), err)
	}
	return v, true, nil
}

// nextSeqLocked 持久化序号，单调不回退；调用方持有 s.mu。
func (s *Store) nextSeqLocked() (int64, error) {
	cur := s.maxSeq
	if v, ok, err := readCounter(s.seqClockPath()); err != nil {
		return 0, err
	} else if ok && v > cur {
		cur = v
	}
	next := cur + 1
	if err := atomicWriteFile(s.seqClockPath(), []byte(fmt.Sprintf("%d\n", next))); err != nil {
		return 0, err
	}
	s.maxSeq = next
	return next, nil
}

// AppendEvidence 追加处理日志（证据）。由调用方在提交之后、按自己的顺序调用。
func (s *Store) AppendEvidence(org, msg string) int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur := s.logSeq
	if v, ok, _ := readCounter(s.logClockPath()); ok && v > cur {
		cur = v
	}
	seq := cur + 1
	if err := atomicWriteFile(s.logClockPath(), []byte(fmt.Sprintf("%d\n", seq))); err != nil {
		return seq
	}
	s.logSeq = seq
	p := s.logPath(org)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return seq
	}
	f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return seq
	}
	fmt.Fprintf(f, "%d %s\n", seq, msg)
	f.Close()
	return seq
}

func (s *Store) SeedOriginal(lic License) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok, err := readMaybe(s.originalPath()); err != nil {
		return err
	} else if ok {
		return nil
	}
	if err := atomicWriteFile(s.originalPath(), mustJSON(lic)); err != nil {
		return err
	}
	c := lic
	s.original = &c
	return nil
}

func (s *Store) originalLocked() *License {
	if s.original != nil {
		return s.original
	}
	if b, ok, err := readMaybe(s.originalPath()); err == nil && ok {
		var lic License
		if json.Unmarshal(b, &lic) == nil {
			s.original = &lic
		}
	}
	return s.original
}

// CommitHandover 让交接提交成为承诺。以 CommitID 命名文件，天然幂等。
// 返回 (是否新提交, 已落盘的记录, err)。
func (s *Store) CommitHandover(h *Handover) (bool, *Handover, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	// 崩溃点：进程在争取承诺之前就死了（文件不会出现）。
	s.crash.mark("handover-pre")

	h.Hash = h.contentHash()
	if ex, err := s.loadOneHandoverLocked(h.CommitID); err != nil {
		return false, nil, err
	} else if ex != nil {
		if ex.Hash != h.Hash {
			return false, nil, fmt.Errorf("%w: commit %s", ErrConflict, h.CommitID)
		}
		s.handovers[h.CommitID] = ex
		return false, ex, nil // 丢回应后重试：不重复提交
	}
	orig := s.originalLocked()
	if orig == nil {
		return false, nil, errors.New("没有原许可，交接无从绑定")
	}
	if !h.Prev.same(orig.Ref()) {
		if sameNumberDifferentDigest(h.Prev, orig.Ref()) {
			return false, nil, fmt.Errorf("%w: 交接绑定旧版同号异摘要 %s vs %s",
				ErrTargetMismatch, h.Prev.Header(), orig.Ref().Header())
		}
		return false, nil, fmt.Errorf("%w: handover prev=%s orig=%s",
			ErrTargetMismatch, h.Prev.Header(), orig.Ref().Header())
	}
	// 承诺前自校验双向确认：根相同/签名不符等都在此处被拒。
	if s.reg != nil {
		if err := VerifyPair(s.reg, h.From, h.To, orig.Ref(), orig.Epoch); err != nil {
			return false, nil, err
		}
		// 落盘的新许可必须正是两侧确认所绑定的那一份。
		if !h.Grant.Ref().same(h.From.NewLicense) {
			return false, nil, fmt.Errorf("E_GRANT_MISMATCH: 落盘许可 %s 与确认绑定 %s 不一致",
				h.Grant.Ref().Header(), h.From.NewLicense.Header())
		}
		if h.Grant.Perm != h.Target.Perm || h.Grant.Epoch != h.Target.Epoch || h.Grant.Root != h.Target.Root {
			return false, nil, fmt.Errorf("E_GRANT_TARGET: 落盘许可与目标权限不一致")
		}
	}

	seq, err := s.nextSeqLocked()
	if err != nil {
		return false, nil, err
	}
	h.Seq = seq
	if err := atomicWriteFile(s.CommitPath(h.CommitID), mustJSON(h)); err != nil {
		return false, nil, err
	}
	s.crash.mark("handover-file") // 承诺点之后；此处崩溃只会丢回应，不会丢承诺
	s.handovers[h.CommitID] = h
	return true, h, nil
}

// RevokeOld 让旧组织的撤回成为承诺。
func (s *Store) RevokeOld(r *Revocation) (bool, *Revocation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.crash.mark("revoke-pre")

	r.Hash = r.contentHash()
	if ex, err := s.loadOneRevocationLocked(r.RevokeID); err != nil {
		return false, nil, err
	} else if ex != nil {
		if ex.Hash != r.Hash {
			return false, nil, fmt.Errorf("%w: revoke %s", ErrConflict, r.RevokeID)
		}
		s.revocations[r.RevokeID] = ex
		return false, ex, nil
	}
	orig := s.originalLocked()
	if orig == nil {
		return false, nil, errors.New("没有原许可可撤销")
	}
	if !r.Target.same(orig.Ref()) {
		if sameNumberDifferentDigest(r.Target, orig.Ref()) {
			return false, nil, fmt.Errorf("%w: 撤销目标旧版同号异摘要 %s vs %s",
				ErrTargetMismatch, r.Target.Header(), orig.Ref().Header())
		}
		return false, nil, fmt.Errorf("%w: revoke target=%s orig=%s",
			ErrTargetMismatch, r.Target.Header(), orig.Ref().Header())
	}
	if !r.From.PrevLicense.same(orig.Ref()) || !r.To.PrevLicense.same(orig.Ref()) {
		return false, nil, fmt.Errorf("%w: 撤销携带的确认未绑定真实旧许可", ErrTargetMismatch)
	}
	if s.reg != nil {
		if err := VerifyPair(s.reg, r.From, r.To, orig.Ref(), orig.Epoch); err != nil {
			return false, nil, err
		}
	}

	seq, err := s.nextSeqLocked()
	if err != nil {
		return false, nil, err
	}
	r.Seq = seq
	if err := atomicWriteFile(s.RevokePath(r.RevokeID), mustJSON(r)); err != nil {
		return false, nil, err
	}
	s.crash.mark("revoke-file")
	s.revocations[r.RevokeID] = r
	return true, r, nil
}

// ---- 加载 / 重启 ----

func (s *Store) Load() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.original = nil
	s.handovers = map[string]*Handover{}
	s.revocations = map[string]*Revocation{}
	s.maxSeq = 0
	s.logSeq = 0

	if b, ok, err := readMaybe(s.originalPath()); err != nil {
		return err
	} else if ok {
		var lic License
		if err := json.Unmarshal(b, &lic); err != nil {
			return fmt.Errorf("原许可: %w", err)
		}
		s.original = &lic
	}
	if err := s.loadHandoversLocked(); err != nil {
		return err
	}
	if err := s.loadRevocationsLocked(); err != nil {
		return err
	}
	if v, ok, err := readCounter(s.logClockPath()); err != nil {
		return err
	} else if ok && v > s.logSeq {
		s.logSeq = v
	}
	return nil
}

func (s *Store) loadOneHandoverLocked(id string) (*Handover, error) {
	b, ok, err := readMaybe(s.CommitPath(id))
	if err != nil || !ok {
		return nil, err
	}
	var h Handover
	if err := json.Unmarshal(b, &h); err != nil {
		return nil, fmt.Errorf("commits/%s.json: %w", id, err)
	}
	if h.CommitID != id {
		return nil, fmt.Errorf("commits/%s.json: 文件内编号为 %q", id, h.CommitID)
	}
	if h.Hash != h.contentHash() {
		return nil, fmt.Errorf("commits/%s.json: 摘要不符（同号异摘要）", id)
	}
	return &h, nil
}

func (s *Store) loadOneRevocationLocked(id string) (*Revocation, error) {
	b, ok, err := readMaybe(s.RevokePath(id))
	if err != nil || !ok {
		return nil, err
	}
	var r Revocation
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, fmt.Errorf("revokes/%s.json: %w", id, err)
	}
	if r.RevokeID != id {
		return nil, fmt.Errorf("revokes/%s.json: 文件内编号为 %q", id, r.RevokeID)
	}
	if r.Hash != r.contentHash() {
		return nil, fmt.Errorf("revokes/%s.json: 摘要不符（同号异摘要）", id)
	}
	return &r, nil
}

func (s *Store) loadHandoversLocked() error {
	ents, err := os.ReadDir(s.path("commits"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	sort.Slice(ents, func(i, j int) bool { return ents[i].Name() < ents[j].Name() })
	for _, e := range ents {
		if e.IsDir() || filepath.Ext(e.Name()) != ".json" {
			continue
		}
		id := e.Name()[:len(e.Name())-len(".json")]
		h, err := s.loadOneHandoverLocked(id)
		if err != nil {
			return err
		}
		s.handovers[id] = h
		if h.Seq > s.maxSeq {
			s.maxSeq = h.Seq
		}
	}
	return nil
}

func (s *Store) loadRevocationsLocked() error {
	ents, err := os.ReadDir(s.path("revokes"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	sort.Slice(ents, func(i, j int) bool { return ents[i].Name() < ents[j].Name() })
	for _, e := range ents {
		if e.IsDir() || filepath.Ext(e.Name()) != ".json" {
			continue
		}
		id := e.Name()[:len(e.Name())-len(".json")]
		r, err := s.loadOneRevocationLocked(id)
		if err != nil {
			return err
		}
		s.revocations[id] = r
		if r.Seq > s.maxSeq {
			s.maxSeq = r.Seq
		}
	}
	return nil
}

// ---- 查询 ----

type View struct {
	OldVisible bool
	NewVisible bool
}

func (v View) String() string { return fmt.Sprintf("old=%t new=%t", v.OldVisible, v.NewVisible) }
func (v View) Equal(o View) bool {
	return v.OldVisible == o.OldVisible && v.NewVisible == o.NewVisible
}

func (s *Store) ViewNow() View {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.viewLocked()
}

func (s *Store) viewLocked() View {
	var v View
	if orig := s.originalLocked(); orig != nil {
		ref := orig.Ref()
		v.OldVisible = true
		for _, r := range s.revocations {
			if r.Target.same(ref) {
				v.OldVisible = false
				break
			}
		}
	}
	v.NewVisible = len(s.handovers) > 0
	return v
}

// VisiblePerms 返回每个组织实际可见的权限集合。
func (s *Store) VisiblePerms() map[string]map[string]bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]map[string]bool{
		OrgOld: {},
		OrgNew: {},
	}
	if orig := s.originalLocked(); orig != nil {
		revoked := false
		ref := orig.Ref()
		for _, r := range s.revocations {
			if r.Target.same(ref) {
				revoked = true
				break
			}
		}
		if !revoked {
			out[OrgOld][orig.Perm] = true
		}
	}
	for _, h := range s.handovers {
		out[OrgNew][h.Grant.Perm] = true
	}
	return out
}

func (s *Store) HandoverSeq() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	var best int64
	for _, h := range s.handovers {
		if h.Seq > best {
			best = h.Seq
		}
	}
	return best
}

func (s *Store) RevokeSeq() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	var best int64
	for _, r := range s.revocations {
		if r.Seq > best {
			best = r.Seq
		}
	}
	return best
}

// CommitmentOrder 以已落盘核准文件的序号裁决，不使用任何日志时间。
func (s *Store) CommitmentOrder() string {
	h, r := s.HandoverSeq(), s.RevokeSeq()
	switch {
	case h == 0 && r == 0:
		return "无承诺"
	case h == 0:
		return "撤销先成为承诺"
	case r == 0:
		return "交接提交先成为承诺"
	case r < h:
		return "撤销先成为承诺"
	case h < r:
		return "交接提交先成为承诺"
	default:
		return "序号相同（不应发生）"
	}
}

// LogOrder 读取两侧处理日志的追加次序号，仅用于对照。
func (s *Store) LogOrder() string {
	minOld, minNew := int64(-1), int64(-1)
	for _, org := range []string{OrgOld, OrgNew} {
		b, ok, err := readMaybe(s.logPath(org))
		if err != nil || !ok {
			continue
		}
		for _, ln := range lines(b) {
			var seq int64
			if _, err := fmt.Sscanf(string(ln), "%d", &seq); err != nil {
				continue
			}
			if org == OrgOld && (minOld < 0 || seq < minOld) {
				minOld = seq
			}
			if org == OrgNew && (minNew < 0 || seq < minNew) {
				minNew = seq
			}
		}
	}
	switch {
	case minOld < 0 && minNew < 0:
		return "无日志"
	case minOld < 0:
		return "日志中只有交接"
	case minNew < 0:
		return "日志中只有撤销"
	case minOld < minNew:
		return "日志中撤销在前"
	case minNew < minOld:
		return "日志中交接在前"
	default:
		return "日志序号相同"
	}
}
