package web

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"byge/internal/identity"
	"byge/internal/model"
	"byge/internal/service"
)

// pods is a workload verifier that knows two tokens.
type pods map[string]identity.User

func (p pods) Verify(_ context.Context, token, _ string) (identity.User, error) {
	if u, ok := p[token]; ok {
		return u, nil
	}
	return identity.User{}, errors.New("unknown")
}

// boardForPods is a seeded board with both halves of the server on it, behind
// the identity middleware, and both services granted the most there is: owner.
func boardForPods(t *testing.T) (*env, *model.Comment) {
	t.Helper()
	e := mountedAPI(t)
	e.user = ""
	for _, group := range []string{"bots", "others"} {
		if err := e.st.SetGrant(context.Background(), &model.Grant{
			BoardID: e.board.ID, Principal: model.IDPPrincipal(group), Role: model.RoleOwner,
		}); err != nil {
			t.Fatal(err)
		}
	}
	cm, err := e.svc.AddComment(ownerCtx(), e.card.ID, "service:bot", "hello")
	if err != nil {
		t.Fatal(err)
	}
	e.h = identity.Middleware(identity.Config{
		Mode: identity.ModeAccess, Required: true,
		Workload: pods{
			"bot":   {Service: "bot", Groups: []string{"bots"}, Restricted: true},
			"other": {Service: "other", Groups: []string{"others"}},
		},
	})(e.h)
	return e, cm
}

// asPod sends a request the way a pod does: JSON under the API, a form elsewhere.
func (e *env) asPod(token, method, path, body string) *httptest.ResponseRecorder {
	ct := "application/x-www-form-urlencoded"
	if strings.HasPrefix(path, apiPrefix) {
		ct = "application/json"
	}
	return e.do(method, path, strings.NewReader(body), identity.WorkloadTokenHeader, token, "Content-Type", ct)
}

// refusedToARestrictedService is every route that deletes or administers, as
// {method, path, body}. Each must be a 403 for the restricted service and must
// not be one for a service without the restriction.
func refusedToARestrictedService(e *env, cm *model.Comment) [][3]string {
	b, c, col, label := e.board.Slug, string(e.card.ID), string(e.board.Columns[1].ID), string(e.board.Labels[0].ID)
	api := "/api/v1/boards/" + b
	page := "/b/" + b
	columns := make([]string, len(e.board.Columns))
	for i, column := range e.board.Columns {
		columns[i] = `"` + string(column.ID) + `"`
	}
	return [][3]string{
		{"DELETE", "/api/v1/cards/" + c, ""},
		{"DELETE", "/api/v1/comments/" + string(cm.ID), ""},
		{"DELETE", api + "/labels/" + label, ""},
		{"DELETE", api + "/columns/" + col, ""},
		{"DELETE", api, ""},
		{"POST", api + "/cards/bulk", `{"action":"delete","ids":["` + c + `"]}`},
		{"PATCH", api, `{"name":"Renamed"}`},
		{"PUT", api + "/layout", `{"layout":"rows"}`},
		{"PUT", api + "/sla", `{}`},
		{"POST", api + "/columns", `{"name":"New"}`},
		{"PUT", api + "/columns/order", `{"order":[` + strings.Join(columns, ",") + `]}`},
		{"PATCH", api + "/columns/" + col, `{"name":"Other"}`},
		{"POST", api + "/labels", `{"name":"new","color":"#000000"}`},
		{"PATCH", api + "/labels/" + label, `{"name":"other"}`},

		{"POST", "/cards/" + c + "/delete", ""},
		{"POST", "/comments/" + string(cm.ID) + "/delete", ""},
		{"POST", page + "/cards/bulk", "action=delete&ids=" + c},
		{"POST", page + "/delete", "confirm=Demo+Board"},
		{"POST", page + "/labels/" + label + "/delete", ""},
		{"POST", page + "/columns/" + col + "/delete", ""},
		{"POST", page + "/labels", "name=new&color=%23000000"},
		{"POST", page + "/labels/" + label, "name=other&color=%23000000"},
		{"POST", page + "/columns", "name=New"},
		{"POST", page + "/columns/" + col, "name=Other"},
		{"POST", page + "/columns/" + col + "/move", "dir=left"},
		{"POST", page + "/layout", "layout=rows"},
		{"POST", page + "/sla", "start=08:00&end=17:00"},
		{"POST", page + "/claim", ""},
		{"GET", page + "/access", ""},
		{"POST", page + "/access", "kind=idp&id=x&role=owner"},
		{"POST", page + "/access/delete", "kind=idp&id=others"},
		{"GET", "/groups", ""},
		{"POST", "/groups", "name=x"},
		{"POST", "/groups/x", "name=x"},
		{"POST", "/groups/x/delete", ""},
		{"POST", "/boards", "name=Mine"},
		{"POST", "/api/v1/boards", `{"name":"Mine"}`},
	}
}

func TestARestrictedServiceMayNotDeleteOrAdminister(t *testing.T) {
	e, cm := boardForPods(t)
	for _, r := range refusedToARestrictedService(e, cm) {
		if rr := e.asPod("bot", r[0], r[1], r[2]); rr.Code != http.StatusForbidden {
			t.Errorf("%s %s = %d, want 403", r[0], r[1], rr.Code)
		}
	}
	if _, err := e.svc.Card(ownerCtx(), e.card.ID); err != nil {
		t.Errorf("the card is gone: %v", err)
	}
}

// The same middleware lets the other service through, so the list above is
// refused for the restriction and not because nobody may. Each route gets a
// board of its own, since most of them change it.
func TestAServiceWithoutTheRestrictionKeepsItsRights(t *testing.T) {
	probe, probeComment := boardForPods(t)
	for i, r := range refusedToARestrictedService(probe, probeComment) {
		// Claiming, groups and new boards need a person, restricted or not.
		if strings.HasSuffix(r[1], "/claim") || strings.HasPrefix(r[1], "/groups") ||
			r[1] == "/boards" || r[1] == "/api/v1/boards" {
			continue
		}
		e, cm := boardForPods(t)
		// A comment is its author's to delete.
		own, err := e.svc.AddComment(ownerCtx(), e.card.ID, "service:other", "mine")
		if err != nil {
			t.Fatal(err)
		}
		cm.ID = own.ID
		f := refusedToARestrictedService(e, cm)[i]
		if rr := e.asPod("other", f[0], f[1], f[2]); rr.Code >= 400 {
			t.Errorf("%s %s = %d for the unrestricted service: %s", f[0], f[1], rr.Code, rr.Body)
		}
	}
}

func TestARestrictedServiceStillWorksTheCards(t *testing.T) {
	e, _ := boardForPods(t)
	c, api := string(e.card.ID), "/api/v1/boards/"+e.board.Slug
	for _, r := range [][3]string{
		{"GET", api + "/cards", ""},
		{"POST", api + "/cards", `{"title":"from a pod"}`},
		{"PUT", "/api/v1/cards/" + c, `{"column_id":"` + string(e.board.Columns[0].ID) + `","title":"edited"}`},
		{"POST", "/api/v1/cards/" + c + "/comments", `{"body":"done"}`},
		{"POST", "/api/v1/cards/" + c + "/archive", ""},
		{"POST", "/api/v1/cards/" + c + "/restore", ""},
	} {
		if rr := e.asPod("bot", r[0], r[1], r[2]); rr.Code >= 300 {
			t.Errorf("%s %s = %d: %s", r[0], r[1], rr.Code, rr.Body)
		}
	}
	comments, err := e.svc.Comments(ownerCtx(), e.card.ID)
	if err != nil || comments[len(comments)-1].Author != "service:bot" {
		t.Errorf("author: %+v %v", comments, err)
	}
}

// The service layer holds on its own, with no middleware in front of it.
func TestTheServiceRefusesARestrictedCallerByItself(t *testing.T) {
	e, cm := boardForPods(t)
	ctx := identity.NewContext(context.Background(), identity.User{Service: "bot", Groups: []string{"bots"}, Restricted: true})
	_, commentErr := e.svc.DeleteComment(ctx, cm.ID, "service:bot")
	_, bulkErr := e.svc.Bulk(ctx, e.board.ID, service.BulkDelete, []model.ID{e.card.ID}, "")
	_, grantsErr := e.svc.BoardGrants(ctx, e.board.ID)
	for name, err := range map[string]error{
		"card": e.svc.DeleteCard(ctx, e.card.ID), "comment": commentErr, "bulk": bulkErr,
		"grants": grantsErr, "board": e.svc.DeleteBoard(ctx, e.board.ID),
		"label": e.svc.DeleteLabel(ctx, e.board.Labels[0].ID),
	} {
		if !errors.Is(err, service.ErrForbidden) {
			t.Errorf("%s: %v, want ErrForbidden", name, err)
		}
	}
}
