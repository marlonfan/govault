package ui

import (
	"fmt"
	"testing"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
	"github.com/txchen/govault/internal/vaultcore/api"
	"github.com/txchen/govault/internal/vaultcore/state"
)

func TestVaultSearchResetsListScroll(t *testing.T) {
	svc := newMockVaultService(state.StatusUnlocked)
	for i := range 80 {
		id := fmt.Sprintf("entry-%02d", i)
		svc.ciphers[id] = &state.Cipher{
			ID: id, Type: api.CipherTypeLogin, Name: id, Favorite: i < 40,
		}
		svc.order = append(svc.order, id)
	}

	const list = "id:vault-item-list"
	var m *AppModel
	app := nsgotest.Start(t, func(cx *core.Scope) core.Node {
		m = NewAppModel(cx, svc, PlatformHooks{})
		m.SetSidebarFilter(state.SearchFilter{Category: state.FilterFavorites})
		return MainWindowView(cx, m)
	}, nsgotest.Size(1100, 760))

	scrollView := func() *nsgotest.View {
		t.Helper()
		for _, child := range app.Find(list).Children {
			if child.Kind == nsgotest.KindScroll {
				return child
			}
		}
		t.Fatal("vault list has no scroll view")
		return nil
	}
	scrollDown := func() {
		t.Helper()
		app.ScrollTo(fmt.Sprintf("view:%d", scrollView().ID), core.Point{Y: 850})
		if scrollView().Offset.Y <= 0 {
			t.Fatal("expected a scrolled vault list")
		}
	}
	checkTop := func() {
		t.Helper()
		app.Settle()
		if got := scrollView().Offset.Y; got != 0 {

			t.Fatalf("list offset = %v, want 0", got)
		}
	}

	scrollDown()
	app.Type("id:vault-search", "entry")
	checkTop()

	scrollDown()
	app.Post(m.RefreshVaultData)
	app.Settle()
	if scrollView().Offset.Y <= 0 {
		t.Fatal("refresh unexpectedly reset the list scroll")
	}
	app.Press("id:search-scope-all")
	checkTop()

	scrollDown()
	app.Press("id:vault-search-clear")
	checkTop()
}
