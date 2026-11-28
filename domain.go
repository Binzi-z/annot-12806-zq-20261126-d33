package main

// domain.go — 合成世界：两个组织、两个真实控制根、两代身份、原许可、新许可、
// 以及把旧许可/新许可/目标权限/身份代/控制根全部绑定的双向确认。
//
// 所有身份均为合成数据，由名字确定性派生密钥；不含任何真实个人或组织。

type World struct {
	Reg *RootRegistry

	OldPrincipal Principal
	NewPrincipal Principal

	OldRoot string
	NewRoot string

	Original License // 旧组织原许可：v1
	NewGrant License // 新组织新许可：同号 v2（合法换版）

	From Attestation // 旧组织：撤回确认
	To   Attestation // 新组织：接手确认

	CommitID string
	RevokeID string
}

func syntheticRootID(org, label string) string {
	return "ROOT-" + shortHash("synthetic-root|"+org+"|"+label)
}

func DefaultWorld() *World {
	oldP := SyntheticPrincipal("synthetic:acme-duty-alpha")
	newP := SyntheticPrincipal("synthetic:globex-duty-beta")

	oldRoot := syntheticRootID("acme-ops", "primary")
	newRoot := syntheticRootID("globex-ops", "primary")

	reg := NewRootRegistry()
	reg.AddRoot(oldRoot, OrgOld, oldP)
	reg.AddRoot(newRoot, OrgNew, newP)

	licID := "LIC-" + shortHash("synthetic-license|ops-handover")
	orig := License{
		ID:      licID,
		Version: 1,
		Holder:  "synthetic:acme-duty-alpha",
		Perm:    PermName,
		Epoch:   1,
		Root:    oldRoot,
	}
	prevRef := orig.Ref()

	// 同号换版：编号相同、版本递增。旧许可只是被绑定为来源，不是父节点。
	newGrant := License{
		ID:      licID,
		Version: 2,
		Holder:  "synthetic:globex-duty-beta",
		Perm:    PermName,
		Epoch:   2,
		Root:    newRoot,
		Parent:  &prevRef,
	}
	newRef := newGrant.Ref()

	target := Permission{Org: OrgNew, Perm: PermName, Epoch: 2, Root: newRoot}

	from := Attestation{
		Kind:          "withdraw",
		Org:           OrgOld,
		PrevLicense:   prevRef,
		NewLicense:    newRef,
		PrevEpoch:     orig.Epoch,
		Target:        target,
		IdentityEpoch: 1,
		RootID:        oldRoot,
		KeyID:         oldP.keyID(),
	}
	from = SignAttestation(from, oldP.Priv)

	to := Attestation{
		Kind:          "accept",
		Org:           OrgNew,
		PrevLicense:   prevRef,
		NewLicense:    newRef,
		PrevEpoch:     orig.Epoch,
		Target:        target,
		IdentityEpoch: 2,
		RootID:        newRoot,
		KeyID:         newP.keyID(),
	}
	to = SignAttestation(to, newP.Priv)

	w := &World{
		Reg:          reg,
		OldPrincipal: oldP,
		NewPrincipal: newP,
		OldRoot:      oldRoot,
		NewRoot:      newRoot,
		Original:     orig,
		NewGrant:     newGrant,
		From:         from,
		To:           to,
	}
	w.CommitID = "HND-" + shortHash(prevRef.Header() + "|" + newRef.Header() + "|" + target.Fingerprint())[:16]
	w.RevokeID = "RVK-" + shortHash(prevRef.Header() + "|" + target.Fingerprint())[:16]
	return w
}

func (w *World) Verify() error {
	return VerifyPair(w.Reg, w.From, w.To, w.Original.Ref(), w.Original.Epoch)
}

func (w *World) HandoverRecord() *Handover {
	return &Handover{
		CommitID:  w.CommitID,
		Grant:     w.NewGrant,
		Prev:      w.Original.Ref(),
		PrevEpoch: w.Original.Epoch,
		Target:    w.From.Target,
		From:      w.From,
		To:        w.To,
	}
}

func (w *World) RevokeRecord() *Revocation {
	return &Revocation{
		RevokeID:  w.RevokeID,
		Target:    w.Original.Ref(),
		PrevEpoch: w.Original.Epoch,
		From:      w.From,
		To:        w.To,
	}
}

// ArchivedLicense 构造“旧版同号异摘要”的攻击样本：编号、版本与原许可相同，
// 但正文不同，因此摘要不同。
func (w *World) ArchivedLicense(mutate string) License {
	l := w.Original
	l.Holder = mutate
	return l
}

// AttestationsBinding 构造把给定旧许可引用绑定进两侧确认的样本。
func (w *World) AttestationsBinding(prev LicenseRef) (Attestation, Attestation) {
	from := w.From
	from.PrevLicense = prev
	from = SignAttestation(Attestation{
		Kind: from.Kind, Org: from.Org, PrevLicense: from.PrevLicense, NewLicense: from.NewLicense,
		PrevEpoch: from.PrevEpoch, Target: from.Target, IdentityEpoch: from.IdentityEpoch,
		RootID: from.RootID, KeyID: from.KeyID,
	}, w.OldPrincipal.Priv)

	to := w.To
	to.PrevLicense = prev
	to = SignAttestation(Attestation{
		Kind: to.Kind, Org: to.Org, PrevLicense: to.PrevLicense, NewLicense: to.NewLicense,
		PrevEpoch: to.PrevEpoch, Target: to.Target, IdentityEpoch: to.IdentityEpoch,
		RootID: to.RootID, KeyID: to.KeyID,
	}, w.NewPrincipal.Priv)
	return from, to
}

// SameRootWorld 构造两个确认共用同一个根的样本，用于验证“根相同不满足
// 独立双人审批”。即使两边都由该根成员签名且各自自洽，也必须被拒绝。
func SameRootWorld() *World {
	w := DefaultWorld()
	shared := syntheticRootID("shared-ops", "one-root")
	w.Reg = NewRootRegistry()
	w.Reg.AddRoot(shared, OrgOld, w.OldPrincipal)
	w.Reg.AddRoot(shared, OrgNew, w.NewPrincipal)
	w.OldRoot, w.NewRoot = shared, shared

	w.From.RootID = shared
	w.From = SignAttestation(Attestation{
		Kind: w.From.Kind, Org: w.From.Org, PrevLicense: w.From.PrevLicense, NewLicense: w.From.NewLicense,
		PrevEpoch: w.From.PrevEpoch, Target: w.From.Target, IdentityEpoch: w.From.IdentityEpoch,
		RootID: w.From.RootID, KeyID: w.From.KeyID,
	}, w.OldPrincipal.Priv)
	w.To.RootID = shared
	w.To = SignAttestation(Attestation{
		Kind: w.To.Kind, Org: w.To.Org, PrevLicense: w.To.PrevLicense, NewLicense: w.To.NewLicense,
		PrevEpoch: w.To.PrevEpoch, Target: w.To.Target, IdentityEpoch: w.To.IdentityEpoch,
		RootID: w.To.RootID, KeyID: w.To.KeyID,
	}, w.NewPrincipal.Priv)
	return w
}
