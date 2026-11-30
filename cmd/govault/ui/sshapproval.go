package ui

import (
	"context"

	"github.com/nsgo-dev/nsgo/base"
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/ui"
	"github.com/txchen/govault/cmd/govault/locales"
	"github.com/txchen/govault/internal/vaultcore/sshagent"
	"github.com/txchen/govault/internal/vaultcore/state"
)

type sshApproval struct {
	request sshagent.SignRequest
	result  chan bool
}

// confirmSSHSign runs on an agent connection's worker. Only the UI thread
// touches the pending prompt, and only one request can be shown at a time.
func (m *AppModel) confirmSSHSign(ctx context.Context, request sshagent.SignRequest) bool {
	prompt := &sshApproval{request: request, result: make(chan bool, 1)}
	m.Scope.Post(func() {
		prefs := m.Prefs.Get()
		status := m.Core.Status()
		if ctx.Err() != nil || !prefs.SSHAgentEnabled || m.sshApproval.Get() != nil {
			prompt.result <- false
			return
		}
		if request.Locked {
			if !prefs.SSHAgentFollowVault || status != state.StatusLocked ||
				m.LockState.Get() != state.StatusLocked || m.LockBusy.Get() || m.ReSignIn.Get() {
				prompt.result <- false
				return
			}
		} else {
			if status != state.StatusUnlocked || m.LockState.Get() != state.StatusUnlocked {
				prompt.result <- false
				return
			}
			if prefs.SSHAgentFollowVault {
				prompt.result <- true
				return
			}
		}
		m.sshApproval.Set(prompt)
		if m.Hooks.ShowSSHApproval != nil {
			m.Hooks.ShowSSHApproval()
		}
	})
	select {
	case approved := <-prompt.result:
		return approved && ctx.Err() == nil
	case <-ctx.Done():
		m.Scope.Post(func() {
			if m.sshApproval.Get() == prompt {
				m.sshApproval.Set(nil)
			}
		})
		return false
	}
}

func (m *AppModel) finishSSHApproval(approved bool) {
	if prompt := m.sshApproval.Get(); prompt != nil {
		m.sshApproval.Set(nil)
		prompt.result <- approved
	}
}

func sshApprovalDialog(cx *core.Scope, m *AppModel) core.Node {
	return ui.Dialog{
		TestID: "ssh-sign-approval",
		Open: func() bool {
			prompt := m.sshApproval.Get()
			return prompt != nil && !prompt.request.Locked
		},
		Title:       locales.SshSignTitle(cx),
		Description: locales.SshSignDescription(cx),
		OnOpenChange: func(open bool, _ base.Reason) {
			if !open {
				m.finishSSHApproval(false)
			}
		},
		Children: []core.Node{
			core.Func(func(cx *core.Scope) core.Node {
				cx.OnKey("escape", func() { m.finishSSHApproval(false) })
				return nil
			}),
			core.Text{
				Class:    "text-[13px] font-medium text-gv-fg",
				MaxLines: 1,
				ContentFunc: func() string {
					if prompt := m.sshApproval.Get(); prompt != nil {
						return prompt.request.Comment
					}
					return ""
				},
			},
			core.Text{
				Class: "text-[12px] text-gv-fg2",
				ContentFunc: func() string {
					if prompt := m.sshApproval.Get(); prompt != nil {
						return prompt.request.Fingerprint
					}
					return ""
				},
			},
		},
		Footer: []core.Node{
			ui.Button{
				TestID:  "ssh-sign-deny",
				Text:    locales.SshSignDeny(cx),
				Variant: ui.ButtonSecondary,
				OnPress: func() { m.finishSSHApproval(false) },
			},
			ui.Button{
				TestID:  "ssh-sign-allow",
				Text:    locales.SshSignAllowOnce(cx),
				Variant: ui.ButtonPrimary,
				OnPress: func() { m.finishSSHApproval(true) },
			},
		},
	}
}

func sshUnlockNotice(m *AppModel) core.Node {
	return core.Show{
		When: func() bool {
			prompt := m.sshApproval.Get()
			return prompt != nil && prompt.request.Locked
		},
		Then: func(cx *core.Scope) core.Node {
			cx.OnKey("escape", func() { m.finishSSHApproval(false) })
			return core.View{
				TestID: "ssh-unlock-notice",
				Class:  "items-center gap-2",
				Children: []core.Node{
					core.Text{Class: "text-center text-[13px] font-medium text-gv-fg", Content: locales.SshUnlockTitle(cx)},
					core.Text{
						Class: "text-center text-[12px] text-gv-fg2",
						ContentFunc: func() string {
							if prompt := m.sshApproval.Get(); prompt != nil {
								return prompt.request.Fingerprint
							}
							return ""
						},
					},
					ui.Button{
						TestID:  "ssh-unlock-deny",
						Text:    locales.SshSignDeny(cx),
						Variant: ui.ButtonSecondary,
						OnPress: func() { m.finishSSHApproval(false) },
					},
				},
			}
		},
	}
}
