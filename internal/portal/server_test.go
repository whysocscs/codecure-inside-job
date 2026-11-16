package portal

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"codecure-inside-job/internal/game"
)

func testApp(t *testing.T) *App {
	t.Helper()
	s, err := game.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	a, err := New("127.0.0.1:18087", s)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func request(t *testing.T, a *App, method, path string, body io.Reader, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(method, "http://127.0.0.1:18087"+path, body)
	if body != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for _, c := range cookies {
		if c != nil {
			r.AddCookie(c)
		}
	}
	w := httptest.NewRecorder()
	a.Handler().ServeHTTP(w, r)
	return w
}

func loginCookie(t *testing.T, a *App) *http.Cookie {
	t.Helper()
	form := url.Values{"username": {"newhire01"}, "password": {"Welcome!2026"}}
	w := request(t, a, "POST", "/login", strings.NewReader(form.Encode()))
	if w.Code != http.StatusSeeOther {
		t.Fatalf("login=%d", w.Code)
	}
	for _, c := range w.Result().Cookies() {
		if c.Name != "cc_session" {
			continue
		}
		if !c.HttpOnly {
			t.Fatal("employee session must be HttpOnly and hidden from reflected XSS")
		}
		a.sessionMu.RLock()
		s, ok := a.sessions[c.Value]
		a.sessionMu.RUnlock()
		if !ok || s.Role != "employee" || s.Username != "newhire01" {
			t.Fatalf("unexpected server session: %+v ok=%v", s, ok)
		}
		return c
	}
	t.Fatal("missing cc_session cookie")
	return nil
}

func adminCookie(a *App) *http.Cookie {
	return &http.Cookie{Name: "cc_session", Value: a.adminSessionToken}
}

func TestRealSessionXSSAndReviewSessionReuseFlow(t *testing.T) {
	a := testApp(t)
	employee := loginCookie(t, a)

	denied := request(t, a, http.MethodGet, "/admin", nil, employee)
	if denied.Code != http.StatusForbidden || !strings.Contains(denied.Body.String(), "employee") {
		t.Fatal("employee session was not denied by the real admin guard")
	}

	search := request(t, a, http.MethodGet, "/helpdesk/search?q=CC-317", nil, employee)
	if !strings.Contains(search.Body.String(), "/helpdesk/review?q=CC-317") {
		t.Fatal("CC-317 did not disclose the legacy review route")
	}
	payload := `<script>alert(document.cookie)</script>`
	preview := request(t, a, http.MethodGet, "/helpdesk/review?q="+url.QueryEscape(payload), nil, employee)
	if !strings.Contains(preview.Body.String(), `<span class="reflected">`+payload+`</span>`) {
		t.Fatal("review route is not a raw reflected XSS sink")
	}
	if strings.Contains(preview.Body.String(), a.adminSessionToken) || !strings.Contains(preview.Body.String(), "navigator.sendBeacon('/internal/review/dialog'") || !strings.Contains(preview.Body.String(), `id="xss-session-copy"`) {
		t.Fatal("review response exposed a token in HTML or omitted XSS execution instrumentation")
	}
	var reviewer *http.Cookie
	for _, c := range preview.Result().Cookies() {
		if c.Name == "cc_review_session" {
			reviewer = c
		}
	}
	if reviewer == nil || reviewer.Value != a.adminSessionToken || reviewer.HttpOnly || reviewer.Path != "/helpdesk/review" {
		t.Fatalf("unexpected path-scoped reviewer session: %+v", reviewer)
	}
	forgedDialog := request(t, a, http.MethodPost, "/internal/review/dialog", strings.NewReader("cc_review_session=wrong"), employee)
	if forgedDialog.Code != http.StatusUnprocessableEntity {
		t.Fatalf("forged reviewer dialog=%d", forgedDialog.Code)
	}
	dialog := request(t, a, http.MethodPost, "/internal/review/dialog", strings.NewReader("cc_review_session="+a.adminSessionToken), employee)
	if dialog.Code != http.StatusNoContent {
		t.Fatalf("reviewer dialog=%d: %s", dialog.Code, dialog.Body.String())
	}
	if !a.store.Snapshot().Completed["m1_xss"] {
		t.Fatal("XSS mission was not completed")
	}

	review := request(t, a, http.MethodGet, "/helpdesk/review?q=CC-317", nil, employee)
	if !strings.Contains(review.Body.String(), `action="/api/session/reuse"`) || !strings.Contains(review.Body.String(), "담당자 세션 확인") {
		t.Fatal("review workflow did not expose the administrator session verification form")
	}
	invalidForm := url.Values{"session_token": {"cc_review_session=not-the-administrator"}}
	invalid := request(t, a, http.MethodPost, "/api/session/reuse", strings.NewReader(invalidForm.Encode()), employee)
	if invalid.Code != http.StatusUnauthorized {
		t.Fatalf("invalid administrator session=%d", invalid.Code)
	}
	reuseForm := url.Values{"session_token": {"cc_review_session=" + a.adminSessionToken}}
	reused := request(t, a, http.MethodPost, "/api/session/reuse", strings.NewReader(reuseForm.Encode()), employee)
	if reused.Code != http.StatusSeeOther || reused.Header().Get("Location") != "/dashboard" {
		t.Fatalf("session reuse=%d location=%q", reused.Code, reused.Header().Get("Location"))
	}
	var admin *http.Cookie
	for _, c := range reused.Result().Cookies() {
		if c.Name == "cc_session" && c.Value == a.adminSessionToken {
			admin = c
			if c.HttpOnly {
				t.Fatal("administrator lab session unexpectedly became HttpOnly")
			}
		}
	}
	if admin == nil {
		t.Fatal("validated administrator session was not applied to the participant browser")
	}
	if !a.store.Snapshot().Completed["m2_admin"] {
		t.Fatal("session replay mission was not completed")
	}
	entered := request(t, a, http.MethodGet, "/admin", nil, admin)
	if entered.Code != http.StatusOK || !strings.Contains(entered.Body.String(), "SESSION REUSED") {
		t.Fatal("validated server-side session did not enter the admin console")
	}
	adminDashboard := request(t, a, http.MethodGet, "/dashboard", nil, admin)
	if adminDashboard.Code != http.StatusOK || !strings.Contains(adminDashboard.Body.String(), "ADMINISTRATOR SESSION VERIFIED") || !strings.Contains(adminDashboard.Body.String(), `href="/admin/audit/download"`) {
		t.Fatal("admin dashboard did not expose the audit record and direct PCAP download")
	}
	pcap := request(t, a, http.MethodGet, "/admin/audit/download", nil, admin)
	if pcap.Code != http.StatusOK || pcap.Header().Get("Content-Type") != "application/x-pcapng" {
		t.Fatalf("pcap=%d %s", pcap.Code, pcap.Body.String())
	}
}

func TestPublicSearchEscapesButReviewReflects(t *testing.T) {
	a := testApp(t)
	employee := loginCookie(t, a)
	payload := `<script>alert(1)</script>`
	public := request(t, a, http.MethodGet, "/helpdesk/search?q="+url.QueryEscape(payload), nil, employee)
	if strings.Contains(public.Body.String(), `<div class="reflected">`+payload) || !strings.Contains(public.Body.String(), "&lt;script&gt;") {
		t.Fatal("public helpdesk did not escape input")
	}
	review := request(t, a, http.MethodGet, "/helpdesk/review?q="+url.QueryEscape(payload), nil, employee)
	if !strings.Contains(review.Body.String(), `<span class="reflected">`+payload+`</span>`) {
		t.Fatal("legacy review did not reflect raw input")
	}
}

func TestRemovedReviewNotificationAndProtectedDialogEndpoint(t *testing.T) {
	a := testApp(t)
	employee := loginCookie(t, a)
	form := url.Values{"url": {"https://example.com/helpdesk/review?q=x"}}
	w := request(t, a, http.MethodPost, "/api/admin-review", strings.NewReader(form.Encode()), employee)
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("removed review notification route=%d", w.Code)
	}
	unauthenticated := request(t, a, http.MethodPost, "/internal/review/dialog", strings.NewReader("cc_review_session="+a.adminSessionToken))
	if unauthenticated.Code != http.StatusFound {
		t.Fatalf("unauthenticated review dialog=%d", unauthenticated.Code)
	}
}

func TestPwnablePageHasNoRefreshFuzzingTransition(t *testing.T) {
	a := testApp(t)
	if err := a.store.Complete("m3_network"); err != nil {
		t.Fatal(err)
	}
	page := request(t, a, http.MethodGet, "/missions/pwnable", nil, adminCookie(a))
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `href="/missions/fuzzing"`) || !strings.Contains(page.Body.String(), "페이지를 새로고침할 필요가 없습니다") {
		t.Fatal("PWNABLE page did not expose the no-refresh FUZZING transition")
	}
	if !strings.Contains(page.Body.String(), "프로그램이 스택을 직접 보여줍니다") ||
		!strings.Contains(page.Body.String(), "Distance to marker boundary") ||
		strings.Contains(page.Body.String(), "A 80개") {
		t.Fatal("PWNABLE page did not expose discovery-based stack guidance")
	}
	locked := request(t, a, http.MethodGet, "/missions/fuzzing", nil, adminCookie(a))
	if locked.Code != http.StatusForbidden {
		t.Fatalf("FUZZING opened before PWNABLE completion: %d", locked.Code)
	}
	if err := a.store.Complete("m4_pwn"); err != nil {
		t.Fatal(err)
	}
	unlocked := request(t, a, http.MethodGet, "/missions/fuzzing", nil, adminCookie(a))
	if unlocked.Code != http.StatusOK || !strings.Contains(unlocked.Body.String(), "퍼징 자료 해제") {
		t.Fatal("the existing PWNABLE button did not open FUZZING after external completion")
	}
}

func TestBeginnerStackOverflowProofUnlocksPwnable(t *testing.T) {
	a := testApp(t)
	if err := a.store.Complete("m3_network"); err != nil {
		t.Fatal(err)
	}
	oldProof := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18087/api/pwn/unlock", nil)
	oldProof.Header.Set("X-CodeCure-Proof", "ret2win-v1")
	oldResult := httptest.NewRecorder()
	a.Handler().ServeHTTP(oldResult, oldProof)
	if oldResult.Code != http.StatusForbidden {
		t.Fatalf("legacy ret2win proof unexpectedly accepted: %d", oldResult.Code)
	}
	proof := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18087/api/pwn/unlock", nil)
	proof.Header.Set("X-CodeCure-Proof", "stack-overflow-v1")
	result := httptest.NewRecorder()
	a.Handler().ServeHTTP(result, proof)
	if result.Code != http.StatusOK || !strings.Contains(result.Body.String(), "DIAGNOSTIC MATERIAL CODE: CC-") {
		t.Fatalf("beginner stack overflow proof failed: %d %s", result.Code, result.Body.String())
	}
	if !a.store.Snapshot().Completed["m4_pwn"] {
		t.Fatal("beginner stack overflow did not complete PWNABLE")
	}
}

func TestAdminSessionTokenRotates(t *testing.T) {
	a := testApp(t)
	b := testApp(t)
	if a.adminSessionToken == b.adminSessionToken {
		t.Fatal("admin server session token was reused")
	}
}

func TestEvidenceTrailAndSamsungGalaxyS26Final(t *testing.T) {
	a := testApp(t)
	employee := loginCookie(t, a)
	dashboard := request(t, a, http.MethodGet, "/dashboard", nil, employee)
	if dashboard.Code != http.StatusOK || !strings.Contains(dashboard.Body.String(), "증거 연결선") {
		t.Fatal("dashboard did not render the investigation chain")
	}
	if strings.Contains(dashboard.Body.String(), `/admin/audit/download`) {
		t.Fatal("employee dashboard exposed the administrator PCAP download")
	}
	if strings.Contains(dashboard.Body.String(), "Galaxy S26") {
		t.Fatal("final model leaked before the DFIR/device lookup")
	}
	for _, id := range []string{"m1_xss", "m2_admin", "m3_network", "m4_pwn", "m5_fuzz", "m6_dfir"} {
		if err := a.store.Complete(id); err != nil {
			t.Fatal(err)
		}
	}
	v := game.ValuesFor(a.store.Snapshot())
	device := request(t, a, http.MethodGet, "/device-management?id="+url.QueryEscape(v.RegistryID), nil, adminCookie(a))
	if device.Code != http.StatusOK || !strings.Contains(device.Body.String(), "Samsung") || !strings.Contains(device.Body.String(), "Galaxy S26") {
		t.Fatal("verified registration ID did not resolve to Samsung Galaxy S26")
	}
	wrong := url.Values{"manufacturer": {"Samsung"}, "model": {"Galaxy S25"}}
	if got := request(t, a, http.MethodPost, "/api/final", strings.NewReader(wrong.Encode()), adminCookie(a)); got.Code != http.StatusUnprocessableEntity {
		t.Fatalf("wrong final answer=%d", got.Code)
	}
	right := url.Values{"manufacturer": {"Samsung"}, "model": {"Galaxy S26"}}
	if got := request(t, a, http.MethodPost, "/api/final", strings.NewReader(right.Encode()), adminCookie(a)); got.Code != http.StatusSeeOther {
		t.Fatalf("correct final answer=%d", got.Code)
	}
	completed := request(t, a, http.MethodGet, "/completed", nil, adminCookie(a))
	if completed.Code != http.StatusOK || !strings.Contains(completed.Body.String(), "CASE CLOSED · CC-317") || !strings.Contains(completed.Body.String(), "Galaxy S26") {
		t.Fatal("completion page did not close the evidence chain")
	}
}

func TestEverySecondHintCanBeOpened(t *testing.T) {
	a := testApp(t)
	employee := loginCookie(t, a)
	for _, id := range []string{"m1-2", "m2-2", "m3-2", "m4-2", "m5-2", "m6-2", "m7-2"} {
		w := request(t, a, http.MethodPost, "/api/hints/"+id, nil, employee)
		if w.Code != http.StatusSeeOther || !a.store.Snapshot().HintsUsed[id] {
			t.Fatalf("hint %s returned %d or was not recorded", id, w.Code)
		}
	}
}

func TestRejectsNonLoopbackBinding(t *testing.T) {
	s, err := game.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = New("0.0.0.0:8087", s); err == nil {
		t.Fatal("non-loopback binding accepted")
	}
}
