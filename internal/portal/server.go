package portal

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	challengedfir "codecure-inside-job/internal/dfir"
	challengefuzz "codecure-inside-job/internal/fuzzing"
	"codecure-inside-job/internal/game"
	challengenet "codecure-inside-job/internal/network"
)

type session struct{ Username, Name, Role string }

type App struct {
	addr         string
	store        *game.Store
	operatorCode string
	handler      http.Handler
	server       *http.Server

	sessionMu         sync.RWMutex
	sessions          map[string]session
	adminSessionToken string
}

func New(addr string, store *game.Store) (*App, error) {
	if !strings.HasPrefix(addr, "127.0.0.1:") {
		return nil, errors.New("127.0.0.1 바인딩만 허용됩니다")
	}
	a := &App{
		addr: addr, store: store, operatorCode: strings.ToUpper(randomToken(4)),
		sessions: map[string]session{}, adminSessionToken: randomToken(32),
	}
	a.sessions[a.adminSessionToken] = session{Username: "it_admin", Name: "김민준 · IT 관리자", Role: "admin"}
	mux := http.NewServeMux()
	a.routes(mux)
	a.handler = a.securityHeaders(mux)
	a.server = &http.Server{Addr: addr, Handler: a.handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second}
	return a, nil
}

func (a *App) Handler() http.Handler { return a.handler }

func (a *App) ListenAndServe() error {
	ln, err := net.Listen("tcp4", a.addr)
	if err != nil {
		return err
	}
	if !ln.Addr().(*net.TCPAddr).IP.IsLoopback() {
		_ = ln.Close()
		return errors.New("loopback 이외 주소에는 바인딩할 수 없습니다")
	}
	err = a.server.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func (a *App) Shutdown(ctx context.Context) error {
	return a.server.Shutdown(ctx)
}

func (a *App) routes(m *http.ServeMux) {
	m.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/dashboard", http.StatusFound) })
	m.HandleFunc("GET /login", a.loginPage)
	m.HandleFunc("POST /login", a.login)
	m.HandleFunc("POST /logout", a.logout)
	m.HandleFunc("GET /dashboard", a.requireUser(a.dashboard))
	m.HandleFunc("GET /employees", a.requireUser(a.employees))
	m.HandleFunc("GET /messages", a.requireUser(a.messages))
	m.HandleFunc("GET /board", a.requireUser(a.board))
	m.HandleFunc("GET /helpdesk/search", a.requireUser(a.helpdesk))
	m.HandleFunc("GET /helpdesk/review", a.requireUser(a.helpdeskReview))
	m.HandleFunc("POST /api/session/reuse", a.requireUser(a.reuseAdminSession))
	m.HandleFunc("POST /internal/review/dialog", a.requireUser(a.reviewSessionDialog))
	m.HandleFunc("GET /admin", a.requireAdmin(a.admin))
	m.HandleFunc("GET /admin/audit", a.requireAdmin(a.audit))
	m.HandleFunc("GET /admin/audit/download", a.requireAdmin(a.downloadAudit))
	m.HandleFunc("POST /api/network/verify", a.requireAdmin(a.verifyNetworkObject))
	m.HandleFunc("GET /missions/pwnable", a.requireAdmin(a.pwnableMission))
	m.HandleFunc("GET /missions/pwnable/linux", a.requireAdmin(a.downloadLinuxDiagnostic))
	m.HandleFunc("GET /api/pwn/unlock", a.pwnUnlock)
	m.HandleFunc("GET /missions/fuzzing", a.requireAdmin(a.fuzzingMission))
	m.HandleFunc("POST /api/fuzzing/package", a.requireAdmin(a.downloadFuzzingPackage))
	m.HandleFunc("POST /api/fuzzing/verify", a.requireAdmin(a.verifyFuzzCrash))
	m.HandleFunc("GET /missions/dfir", a.requireAdmin(a.dfirMission))
	m.HandleFunc("GET /missions/dfir/evidence", a.requireAdmin(a.downloadDFIREvidence))
	m.HandleFunc("POST /api/dfir/verify", a.requireAdmin(a.verifyDFIR))
	m.HandleFunc("GET /device-management", a.requireAdmin(a.deviceManagement))
	m.HandleFunc("POST /api/final", a.requireAdmin(a.verifyFinal))
	m.HandleFunc("GET /completed", a.requireAdmin(a.completedPage))
	m.HandleFunc("POST /api/hints/{id}", a.requireUser(a.useHint))
	m.HandleFunc("GET /hints", a.requireUser(a.hintsPage))
	m.HandleFunc("GET /static/style.css", a.style)
	m.HandleFunc("GET /operator", a.operatorPage)
	m.HandleFunc("POST /operator/rescue", a.operatorRescue)
}

func (a *App) OperatorCode() string { return a.operatorCode }

func (a *App) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		// Inline script is deliberately allowed only for this localhost XSS lab.
		// All network-capable resource classes are constrained to this origin.
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; object-src 'none'; frame-src 'none'; form-action 'self'; base-uri 'none'")
		next.ServeHTTP(w, r)
	})
}

func (a *App) loginPage(w http.ResponseWriter, r *http.Request) {
	a.clearLegacyCookies(w)
	if _, ok := a.current(r); ok {
		http.Redirect(w, r, "/dashboard", http.StatusFound)
		return
	}
	page(w, nil, "로그인", `<main class="login-wrap"><section class="login-card"><div class="brand-mark">CC</div><p class="eyebrow">CODECURE INTERNAL</p><h1>Inside Job</h1><p class="muted">신입 보안 엔지니어 온보딩 포털</p><form method="post" action="/login"><label>사번 또는 계정<input name="username" autocomplete="username" value="newhire01" required></label><label>비밀번호<input type="password" name="password" autocomplete="current-password" value="Welcome!2026" required></label><button type="submit">보안 포털 접속</button></form><p class="login-note">교육용 가상 계정 · 로컬 환경 전용</p></section></main>`)
}

func (a *App) login(w http.ResponseWriter, r *http.Request) {
	a.clearLegacyCookies(w)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", 400)
		return
	}
	if r.FormValue("username") != "newhire01" || r.FormValue("password") != "Welcome!2026" {
		http.Error(w, "계정 정보가 올바르지 않습니다", http.StatusUnauthorized)
		return
	}
	token := a.createSession(session{Username: "newhire01", Name: "신입 보안 엔지니어", Role: "employee"})
	// The employee session remains HttpOnly. The legacy review route issues the
	// deliberately JavaScript-readable, path-scoped reviewer session separately.
	a.setSessionCookie(w, token)
	_ = a.store.Complete("m0_login", "일반 직원 계정")
	http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
}

func (a *App) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie("cc_session"); err == nil {
		a.sessionMu.Lock()
		if c.Value != a.adminSessionToken {
			delete(a.sessions, c.Value)
		}
		a.sessionMu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: "cc_session", Value: "", Path: "/", MaxAge: -1})
	a.clearLegacyCookies(w)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (a *App) clearLegacyCookies(w http.ResponseWriter) {
	for _, name := range []string{"cc_auth", "cc_admin_lab", "cc_lab_context"} {
		http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	}
	http.SetCookie(w, &http.Cookie{Name: "cc_review_session", Value: "", Path: "/helpdesk/review", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteStrictMode})
}

func (a *App) current(r *http.Request) (session, bool) {
	c, err := r.Cookie("cc_session")
	if err != nil {
		return session{}, false
	}
	a.sessionMu.RLock()
	s, ok := a.sessions[c.Value]
	a.sessionMu.RUnlock()
	return s, ok
}

func (a *App) createSession(s session) string {
	token := randomToken(32)
	a.sessionMu.Lock()
	a.sessions[token] = s
	a.sessionMu.Unlock()
	return token
}

func (a *App) setSessionCookie(w http.ResponseWriter, token string) {
	isAdmin := subtle.ConstantTimeCompare([]byte(token), []byte(a.adminSessionToken)) == 1
	http.SetCookie(w, &http.Cookie{Name: "cc_session", Value: token, Path: "/", HttpOnly: !isAdmin, SameSite: http.SameSiteStrictMode})
}

func (a *App) requireUser(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, ok := a.current(r); !ok {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		next(w, r)
	}
}

func (a *App) requireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s, ok := a.current(r)
		if !ok {
			http.Redirect(w, r, "/login", 302)
			return
		}
		if s.Role != "admin" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusForbidden)
			a.render(w, r, "접근 거부", `<section class="panel danger"><p class="eyebrow">403 · ACCESS DENIED</p><h2>실제 IT 관리자 세션이 필요합니다</h2><p>현재 사용자: <code>newhire01</code></p><p>현재 서버 세션: <code>employee</code></p><p>검토 화면의 Reflected XSS로 확인한 담당자 세션을 같은 화면의 세션 확인란에 제출하세요.</p></section>`)
			return
		}
		if c, err := r.Cookie("cc_session"); err == nil {
			a.setSessionCookie(w, c.Value)
		}
		if !a.store.Snapshot().Completed["m2_admin"] {
			_ = a.store.Complete("m2_admin", "담당자 관리자 세션 검증 및 재사용", "/admin 접근")
			_ = a.store.AddMessage(game.UnlockedMessage{ID: "m-network", From: "이서연 · 보안팀", Subject: "CC-317 · 네트워크 감사 증거", Body: "it_admin 세션 재사용이 확인되었습니다. 보안 감사 기록에는 CC-317 / E-0001 등록 점검 당시의 it_audit.pcapng가 있습니다. HTTP 흐름에서 사건 문맥 뒤에 내려받은 실행 파일을 추적하세요.", At: time.Now()})
		}
		next(w, r)
	}
}

func (a *App) dashboard(w http.ResponseWriter, r *http.Request) {
	s, _ := a.current(r)
	st := a.store.Snapshot()
	if s.Role == "admin" {
		values := game.ValuesFor(st)
		deviceCard := `<section class="panel locked"><p class="eyebrow">DEVICE CONTROL · LOCKED</p><h2>기기 관리 시스템</h2><p>충돌 증거에서 회장 기기 등록 ID를 확인하면 조회 권한이 열립니다.</p><span class="status-pill">DFIR 필요</span></section>`
		if st.Completed["m6_dfir"] {
			deviceCard = `<a class="panel link-panel" href="/device-management"><p class="eyebrow">DEVICE CONTROL · AVAILABLE</p><h2>기기 관리 시스템</h2><p>DFIR에서 확보한 등록 ID로 회장 자산을 조회합니다.</p><span class="subtle-link">기기 관리 열기 →</span></a>`
		}
		body := fmt.Sprintf(`<section class="hero admin-hero"><div><p class="eyebrow">ADMINISTRATOR SESSION VERIFIED</p><h1>좋은 아침입니다, %s님.</h1><p>서버가 현재 세션을 <code>it_admin</code>으로 확인했습니다. 사건 CC-317의 제한된 감사 자료를 열람할 수 있습니다.</p></div><div class="admin-seal">ADMIN</div></section><section class="admin-quick"><div class="section-title"><div><p class="eyebrow">ADMIN QUICK ACCESS</p><h2>관리자 전용 조사 자료</h2></div><span class="status-pill complete">접근 허용</span></div><div class="grid two admin-entry-grid"><section class="panel audit-focus"><p class="eyebrow">SECURITY AUDIT · %s</p><h2>CC-317 보안 감사 기록</h2><p>대상 직원 E-0001의 신규 모바일 기기 등록 당시 네트워크 기록입니다. PCAP에서 진단 프로그램 다운로드 흐름을 추적하세요.</p><div class="case-strip"><span>사건 <strong>CC-317</strong></span><span>대상 <strong>E-0001</strong></span><span>파일 <strong>it_audit.pcapng</strong></span></div><div class="button-row"><a class="button" href="/admin/audit">감사 기록 열기</a><a class="button secondary" href="/admin/audit/download" download>PCAP 바로 다운로드</a></div></section>%s</div></section><div class="grid two"><section class="panel"><p class="eyebrow">현재 조사 목표</p><h2>%s</h2><p>%s</p><a class="button" href="%s">조사 계속하기</a></section><section class="panel"><p class="eyebrow">진행 현황</p>%s</section></div>`, template.HTMLEscapeString(s.Name), template.HTMLEscapeString(values.AuditID), deviceCard, objective(st), objectiveDetail(st), objectiveLink(st), progressHTML(st))
		body += `<section class="panel"><p class="eyebrow">INVESTIGATION CHAIN · CC-317</p><h2>증거 연결선</h2><p>각 단계에서 확보한 결과가 다음 분석의 입력으로 이어집니다.</p>` + evidenceTrail(st) + `</section>`
		a.render(w, r, "관리자 대시보드", body)
		return
	}
	body := fmt.Sprintf(`<section class="hero"><div><p class="eyebrow">SECURITY OPERATIONS · NEW ASSIGNMENT</p><h1>좋은 아침입니다, %s님.</h1><p>상호 회장님의 신규 스마트폰 등록 경로를 조사하세요. 모든 활동은 이 로컬 훈련 환경에 기록됩니다.</p></div><div class="threat-dial"><span>LOCAL</span><strong>SAFE</strong></div></section><div class="grid two"><section class="panel"><p class="eyebrow">현재 조사 목표</p><h2>%s</h2><p>%s</p><a class="button" href="%s">조사 계속하기</a></section><section class="panel"><p class="eyebrow">진행 현황</p>%s</section></div>`, template.HTMLEscapeString(s.Name), objective(st), objectiveDetail(st), objectiveLink(st), progressHTML(st))
	body += `<section class="panel"><p class="eyebrow">INVESTIGATION CHAIN · CC-317</p><h2>증거 연결선</h2><p>각 단계에서 확보한 결과가 다음 분석의 입력으로 이어집니다.</p>` + evidenceTrail(st) + `</section>`
	a.render(w, r, "대시보드", body)
}

func (a *App) employees(w http.ResponseWriter, r *http.Request) {
	names := [][3]string{{"상호", "회장", "경영지원"}, {"김민준", "IT 담당자", "인프라운영"}, {"박지훈", "개발팀", "플랫폼"}, {"이서연", "보안팀", "침해대응"}, {"최유진", "인사팀", "People Ops"}, {"정다은", "재무팀", "재무관리"}, {"윤도현", "개발팀", "모바일"}, {"한지우", "법무팀", "컴플라이언스"}, {"오세훈", "영업팀", "Enterprise"}, {"newhire01", "신입 보안 엔지니어", "보안팀"}}
	var b strings.Builder
	b.WriteString(`<section class="page-head"><p class="eyebrow">DIRECTORY</p><h1>직원 디렉터리</h1><p>CodeCure 임직원 10명</p></section><div class="cards">`)
	for _, x := range names {
		fmt.Fprintf(&b, `<article class="person"><div class="avatar">%s</div><h3>%s</h3><p>%s</p><span>%s</span></article>`, string([]rune(x[0])[0]), x[0], x[1], x[2])
	}
	b.WriteString(`</div>`)
	a.render(w, r, "직원 목록", b.String())
}

func (a *App) messages(w http.ResponseWriter, r *http.Request) {
	st := a.store.Snapshot()
	var b strings.Builder
	b.WriteString(`<section class="page-head"><p class="eyebrow">MESSENGER</p><h1>사내 메신저</h1><p>업무 대화와 새 조사 단서를 확인하세요.</p></section><section class="inbox">`)
	for i := len(st.Messages) - 1; i >= 0; i-- {
		m := st.Messages[i]
		fmt.Fprintf(&b, `<article class="message"><div><span class="status-dot"></span><strong>%s</strong><time>%s</time></div><h3>%s</h3><p>%s</p></article>`, template.HTMLEscapeString(m.From), m.At.Local().Format("01/02 15:04"), template.HTMLEscapeString(m.Subject), template.HTMLEscapeString(m.Body))
	}
	b.WriteString(`</section>`)
	a.render(w, r, "메신저", b.String())
}

func (a *App) board(w http.ResponseWriter, r *http.Request) {
	body := `<section class="page-head"><p class="eyebrow">COMPANY BOARD</p><h1>사내 게시판</h1></section><section class="table"><div class="tr head"><span>분류</span><span>제목</span><span>작성자</span></div><div class="tr"><span>공지</span><span>2026년 보안 점검 안내</span><span>이서연</span></div><div class="tr"><span>IT</span><span>신규 단말 등록 절차 변경</span><span>김민준</span></div><div class="tr"><span>복지</span><span>11월 사내 세미나 신청</span><span>최유진</span></div></section>`
	a.render(w, r, "게시판", body)
}

func (a *App) helpdesk(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	result := "검색어를 입력하세요."
	if q == "CC-317" {
		result = `<article class="ticket-result"><div class="ticket-title"><span class="ticket-id">CC-317</span><span class="badge">검토 대기</span></div><h3>신규 모바일 기기 등록 문의</h3><p>요청자: 상호 · 담당자: 김민준 · 최종 업데이트: 오늘 07:18</p><a class="subtle-link" href="/helpdesk/review?q=CC-317">검토 기록 보기 →</a></article>`
	} else if q != "" {
		result = `“` + template.HTMLEscapeString(q) + `”에 대한 공개 문의를 찾지 못했습니다.`
	}
	body := `<section class="page-head"><p class="eyebrow">IT HELPDESK</p><h1>문의 통합 검색</h1><p>문의번호, 요청자 또는 제목으로 IT 지원 기록을 찾습니다.</p></section><section class="panel"><form class="search" method="get"><input name="q" value="` + template.HTMLEscapeString(q) + `" placeholder="문의번호 또는 제목"><button>검색</button></form><div class="search-result"><div>` + result + `</div></div></section>`
	a.render(w, r, "IT 지원센터", body)
}

func (a *App) helpdeskReview(w http.ResponseWriter, r *http.Request) {
	st := a.store.Snapshot()
	viewer, _ := a.current(r)
	q := r.URL.Query().Get("q")
	result := `<div class="empty"><p>조건에 일치하는 검토 기록이 없습니다.</p></div>`
	if q == "CC-317" {
		result = `<div class="activity"><div class="activity-item"><span class="activity-dot"></span><div><strong>문의 접수</strong><small>오늘 07:12 · IT Service Desk</small><p>신규 모바일 기기 등록 요청이 접수되었습니다.</p></div></div><div class="activity-item"><span class="activity-dot"></span><div><strong>담당자 배정</strong><small>오늘 07:18 · 김민준</small><p>등록 전 네트워크 진단 자료를 확인할 예정입니다.</p></div></div></div>`
	}
	instrument := ""
	if viewer.Role == "employee" {
		// INTENTIONAL LAB VULNERABILITY: this legacy reviewer handoff issues a
		// real reviewer token without checking the user's role. Its narrow Path
		// prevents automatic /admin access; the reflected XSS exposes its value.
		http.SetCookie(w, &http.Cookie{Name: "cc_review_session", Value: a.adminSessionToken, Path: "/helpdesk/review", HttpOnly: false, SameSite: http.SameSiteStrictMode})
		instrument = `<script>(()=>{
const original=window.alert.bind(window);
window.alert=(value)=>{
  const text=String(value);
  navigator.sendBeacon('/internal/review/dialog',text);
  const result=original(text);
  const reveal=(attempt)=>{
    const box=document.getElementById('xss-session-capture');
    const field=document.getElementById('xss-session-value');
    const copy=document.getElementById('xss-session-copy');
    const status=document.getElementById('xss-copy-status');
    if(!box||!field||!copy){if(attempt<40)setTimeout(()=>reveal(attempt+1),25);return}
    box.hidden=false;
    field.value=text;
    copy.onclick=async()=>{
      field.focus();field.select();field.setSelectionRange(0,field.value.length);
      let copied=false;
      try{if(navigator.clipboard&&navigator.clipboard.writeText){await navigator.clipboard.writeText(field.value);copied=true}}catch(_){}
      if(!copied)copied=document.execCommand('copy');
      if(status)status.textContent=copied?'클립보드에 복사했습니다.':'입력칸을 선택한 뒤 Ctrl+C를 눌러주세요.';
    };
  };
  setTimeout(()=>reveal(0),0);
  return result;
};
})();</script>`
	}
	status := "브라우저 확인 대기"
	if st.Completed["m1_xss"] {
		status = "세션 확인 대기"
	}
	body := instrument + `<div class="crumbs"><a href="/helpdesk/search">문의 검색</a><span>/</span><span>CC-317</span></div><section class="ticket-head"><div><p class="eyebrow">IT SERVICE DESK · REVIEW</p><h1>신규 모바일 기기 등록 문의</h1><p class="muted">CC-317 · 상호 회장 · 오늘 07:12 접수</p></div><span class="status-pill">검토 대기</span></section><div class="ticket-meta"><div><small>담당자</small><strong>김민준</strong></div><div><small>우선순위</small><strong>보통</strong></div><div><small>요청 유형</small><strong>기기 등록</strong></div><div><small>SLA</small><strong>4시간</strong></div></div><div class="grid review-layout"><section class="panel"><div class="section-title"><div><p class="eyebrow">ACTIVITY SEARCH</p><h2>검토 기록</h2></div></div><form class="search" method="get"><input name="q" value="` + template.HTMLEscapeString(q) + `" placeholder="기록 내 검색"><button>검색</button></form><p class="query-summary">검색 조건: <span class="reflected">` + q + `</span></p>` + result + `</section><section class="panel workflow-card"><p class="eyebrow">REVIEW WORKFLOW</p><h2>담당자 검토</h2><dl><div><dt>검토자</dt><dd>김민준</dd></div><div><dt>현재 상태</dt><dd>` + status + `</dd></div><div><dt>세션 범위</dt><dd>/helpdesk/review</dd></div></dl><p>레거시 담당자 보기 모드가 이 검토 경로에 제한된 세션을 사용합니다.</p>` + sessionReuseForm() + `</section></div>`
	a.render(w, r, "문의 검토 상세", body)
}

func (a *App) reviewSessionDialog(w http.ResponseWriter, r *http.Request) {
	s, ok := a.current(r)
	if !ok || s.Role != "employee" {
		http.NotFound(w, r)
		return
	}
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
	if err != nil {
		http.Error(w, "dialog too large", http.StatusBadRequest)
		return
	}
	dialog := string(b)
	if !strings.Contains(dialog, "cc_review_session="+a.adminSessionToken) {
		http.Error(w, "reviewer session was not observed in the JavaScript dialog", http.StatusUnprocessableEntity)
		return
	}
	_ = a.store.Complete("m1_xss", "담당자 검토 Reflected XSS", "alert(document.cookie) 실행", "경로 제한 관리자 검토 세션 획득")
	_ = a.store.AddMessage(game.UnlockedMessage{ID: "m-session-replay", From: "이서연 · 보안팀", Subject: "CC-317 · 담당자 세션 재사용", Body: "검토 화면에서 확인한 cc_review_session은 경로가 제한된 실제 담당자 세션입니다. 같은 화면의 담당자 세션 확인란에 값을 제출해 전체 관리자 문맥을 재현하세요.", At: time.Now()})
	w.WriteHeader(http.StatusNoContent)
}

func sessionReuseForm() string {
	return `<div class="session-reuse"><p class="eyebrow">SESSION VERIFICATION</p><h3>담당자 세션 확인</h3><p>현재 검토 화면의 XSS 대화상자에서 확인한 <code>cc_review_session</code> 값을 입력합니다. 서버가 실제 활성 담당자 세션인지 검증합니다.</p><div id="xss-session-capture" class="captured-session" hidden><label for="xss-session-value">XSS에서 확인된 값</label><div class="copy-row"><input id="xss-session-value" readonly aria-describedby="xss-copy-status"><button id="xss-session-copy" type="button">값 복사</button></div><small id="xss-copy-status" aria-live="polite">대화상자를 닫은 뒤 이 값을 복사할 수 있습니다.</small></div><form class="stack" method="post" action="/api/session/reuse"><input name="session_token" placeholder="cc_review_session=..." autocomplete="off" required><button>담당자 세션으로 계속</button></form></div>`
}

func (a *App) reuseAdminSession(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	token := submittedSessionToken(r.FormValue("session_token"))
	if !a.store.Snapshot().Completed["m1_xss"] {
		http.Error(w, "Reflected XSS에서 담당자 검토 세션을 먼저 확인하세요", http.StatusConflict)
		return
	}
	if subtle.ConstantTimeCompare([]byte(token), []byte(a.adminSessionToken)) != 1 {
		http.Error(w, "현재 실행의 활성 김민준 관리자 세션과 일치하지 않습니다", http.StatusUnauthorized)
		return
	}
	a.setSessionCookie(w, a.adminSessionToken)
	http.SetCookie(w, &http.Cookie{Name: "cc_review_session", Value: "", Path: "/helpdesk/review", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	if !a.store.Snapshot().Completed["m2_admin"] {
		_ = a.store.Complete("m2_admin", "담당자 관리자 세션 검증 및 재사용", "/admin 접근")
		_ = a.store.AddMessage(game.UnlockedMessage{ID: "m-network", From: "이서연 · 보안팀", Subject: "CC-317 · 네트워크 감사 증거", Body: "김민준 관리자 세션 재사용이 확인되었습니다. 관리자 대시보드의 보안 감사 기록에서 it_audit.pcapng를 내려받아 사건 문맥 뒤의 실행 파일을 추적하세요.", At: time.Now()})
	}
	http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
}

func submittedSessionToken(raw string) string {
	raw = strings.TrimSpace(raw)
	for _, part := range strings.Split(raw, ";") {
		part = strings.TrimSpace(part)
		for _, name := range []string{"cc_review_session=", "cc_session="} {
			if strings.HasPrefix(part, name) {
				return strings.TrimSpace(strings.TrimPrefix(part, name))
			}
		}
	}
	raw = strings.TrimPrefix(raw, "cc_review_session=")
	return strings.TrimSpace(strings.TrimPrefix(raw, "cc_session="))
}

func (a *App) admin(w http.ResponseWriter, r *http.Request) {
	body := `<section class="hero admin-hero"><div><p class="eyebrow">SESSION REUSED · MISSION 02 COMPLETE</p><h1>IT 관리자 콘솔</h1><p>서버가 제출된 담당자 세션 토큰을 <code>it_admin</code>의 활성 세션으로 검증했습니다.</p></div><div class="admin-seal">ADMIN</div></section><div class="grid two"><a class="panel link-panel" href="/admin/audit"><p class="eyebrow">SECURITY AUDIT</p><h2>보안 감사 기록</h2><p>CC-317 관련 PCAP 다운로드 및 HTTP 객체 검증</p></a><a class="panel link-panel locked" href="/device-management"><p class="eyebrow">DEVICE CONTROL</p><h2>기기 관리 시스템</h2><p>DFIR 분석 후 사용</p></a></div><section class="panel success"><h2>담당자 세션 재사용 성공</h2><p>XSS로 확인한 관리자 쿠키 값을 서버 측 세션에 재사용했습니다. 실제 서비스에서는 세션 쿠키에 <code>HttpOnly</code>, TLS, 수명 제한과 이상 접속 탐지를 적용해야 합니다.</p></section>`
	body += handoffPanel("it_admin 세션 재사용 성공", "일반 직원에게 숨겨진 CC-317 보안 감사 기록을 읽을 수 있음", "감사 PCAP에서 회장 단말 등록 직전 내려받은 프로그램 추적", "/admin/audit", "보안 감사 기록 열기")
	a.render(w, r, "관리자 홈", body)
}

func (a *App) audit(w http.ResponseWriter, r *http.Request) {
	st := a.store.Snapshot()
	values := game.ValuesFor(st)
	body := fmt.Sprintf(`<section class="page-head"><p class="eyebrow">AUDIT ID · %s</p><h1>보안 감사 기록</h1><p>사건 CC-317 · 대상 직원 E-0001 · 신규 모바일 기기 등록 점검</p></section><div class="grid two"><section class="panel"><p class="eyebrow">NETWORK CAPTURE</p><h2>it_audit.pcapng</h2><p>정상 HTTP 요청 사이에서 CC-317 처리 문맥과 이어지는 파일 다운로드를 찾고 HTTP 객체를 추출하세요.</p><a class="button" href="/admin/audit/download">PCAP 다운로드</a></section><section class="panel"><p class="eyebrow">OBJECT VERIFICATION</p><h2>추출 파일 검증</h2><p>Wireshark에서 복원한 실행 파일을 제출하세요.</p><form class="stack" method="post" enctype="multipart/form-data" action="/api/network/verify"><input type="file" name="artifact" required><button>추출 객체 검증</button></form></section></div>`, values.AuditID)
	if st.Completed["m3_network"] {
		body += handoffPanel("PCAP HTTP 객체: "+values.ArtifactName, "김민준이 CC-317 기기 등록 점검 직전에 내려받은 진단 프로그램", "프로그램의 기기 설명 입력 경로를 분석해 숨겨진 진단 자료 코드 획득", "/missions/pwnable", "PWNABLE 분석 시작")
	}
	a.render(w, r, "보안 감사 기록", body)
}

func (a *App) downloadAudit(w http.ResponseWriter, r *http.Request) {
	st := a.store.Snapshot()
	values := game.ValuesFor(st)
	exe, err := game.Artifact("codecure_diag_windows.exe")
	if err != nil {
		http.Error(w, "진단 바이너리가 패키지에 없습니다", 500)
		return
	}
	pcap, err := challengenet.BuildAuditPCAP(exe, values.ArtifactName, st.CreatedAt.Add(11*time.Minute))
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	w.Header().Set("Content-Type", "application/x-pcapng")
	w.Header().Set("Content-Disposition", `attachment; filename="it_audit.pcapng"`)
	w.Header().Set("Content-Length", fmt.Sprint(len(pcap)))
	_, _ = w.Write(pcap)
}

func (a *App) verifyNetworkObject(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseMultipartForm(3 << 20); err != nil {
		http.Error(w, "2MB 이하 파일을 선택하세요", 400)
		return
	}
	f, _, err := r.FormFile("artifact")
	if err != nil {
		http.Error(w, "추출한 파일이 필요합니다", 400)
		return
	}
	defer f.Close()
	got, err := io.ReadAll(io.LimitReader(f, 3<<20))
	if err != nil {
		http.Error(w, "파일을 읽을 수 없습니다", 400)
		return
	}
	want, err := game.Artifact("codecure_diag_windows.exe")
	if err != nil {
		http.Error(w, "서버 아티팩트 오류", 500)
		return
	}
	gotHash, wantHash := sha256.Sum256(got), sha256.Sum256(want)
	if subtle.ConstantTimeCompare(gotHash[:], wantHash[:]) != 1 {
		http.Error(w, "PCAP에서 추출한 진단 실행 파일과 일치하지 않습니다", 422)
		return
	}
	st := a.store.Snapshot()
	values := game.ValuesFor(st)
	_ = a.store.Complete("m3_network", "PCAP: it_audit.pcapng", "추출 실행 파일: "+values.ArtifactName)
	_ = a.store.AddMessage(game.UnlockedMessage{ID: "m-pwn", From: "이서연 · 보안팀", Subject: "CC-317 · 진단 유틸리티 취약점 분석", Body: "추출한 실행 파일은 E-0001 신규 기기 등록 직전에 다운로드되었습니다. 기기 설명 입력 경로를 점검해 등록 파서 자료의 해제 코드를 확보하세요. 디버그 심볼은 교육 목적으로 유지되어 있습니다.", At: time.Now()})
	http.Redirect(w, r, "/missions/pwnable", http.StatusSeeOther)
}

func (a *App) pwnableMission(w http.ResponseWriter, r *http.Request) {
	st := a.store.Snapshot()
	if !st.Completed["m3_network"] {
		http.Error(w, "NETWORK 미션을 먼저 완료하세요", 403)
		return
	}
	values := game.ValuesFor(st)
	body := `<section class="page-head"><p class="eyebrow">MISSION 04 · PWNABLE</p><h1>CodeCure Diagnostic Utility</h1><p>기기 설명의 64바이트 스택 버퍼보다 긴 입력을 전달해 바로 뒤의 무결성 마커가 덮이는지 확인하세요.</p></section>`
	body += handoffPanel("PCAP에서 추출한 "+values.ArtifactName, "CC-317 / E-0001 등록 점검에 사용된 CodeCure Diagnostic Utility", "기기 설명 버퍼를 넘는 입력으로 인접 스택 데이터를 변경해 진단 자료 코드 획득", "", "")
	body += `<div class="grid two"><section class="panel"><p class="eyebrow">DISCOVERY MODE · BEGINNER BOF</p><h2>프로그램이 스택을 직접 보여줍니다</h2><ol><li>먼저 메뉴 <code>1</code>을 선택해 컴파일된 프레임의 필드와 크기를 확인합니다.</li><li>메뉴 <code>2</code>에서 짧은 입력부터 시작합니다. 예를 들어 <code>A</code> 16개를 넣습니다.</li><li>출력되는 실시간 스택 지도에서 채워진 칸과 마커까지 남은 거리를 확인합니다.</li><li>같은 프로그램에서 입력을 조금씩 늘리며 어느 경계에서 다음 필드가 바뀌는지 관찰합니다.</li></ol><p>프로그램은 성공 전까지 메뉴로 돌아오므로 매번 다시 실행할 필요가 없습니다. 주소 계산이나 디버거도 기본 풀이에 필요하지 않습니다.</p></section><section class="panel"><p class="eyebrow">LIVE STACK MAP</p><h2>관찰 결과 예시</h2><pre>description[64]&#10;[########][########][........] ... 16/64&#10;integrity_marker[8]  [INTACT]&#10;Distance to marker boundary: 48 byte(s)</pre><p><code>#</code>은 입력이 차지한 칸, <code>.</code>은 아직 비어 있는 칸입니다. 남은 거리를 보고 다음 입력 길이를 스스로 결정하세요.</p><a class="button" href="/missions/pwnable/linux">Linux 대상 다운로드</a></section></div><section class="panel"><p class="eyebrow">SUCCESS SIGNAL</p><h2>마커 경계를 넘으면 해제 코드가 출력됩니다</h2><p>입력이 <code>description</code>의 끝을 넘어 인접한 <code>integrity_marker</code>를 실제로 변경하면 숨겨진 <code>unlock_debug()</code>가 실행됩니다. 코드는 로컬 서버에서 받아오며 실행 파일에 평문으로 들어 있지 않습니다.</p><pre>integrity_marker[OVERWRITTEN]&#10;[!] Stack buffer integrity marker overwritten.&#10;DIAGNOSTIC MATERIAL CODE: CC-...</pre></section>`
	body += `<section class="panel next-mission-card"><p class="eyebrow">NEXT MISSION</p><h2>FUZZING 자료로 이동</h2><p>터미널에서 <code>DIAGNOSTIC MATERIAL CODE</code>를 획득했다면 페이지를 새로고침할 필요가 없습니다. 아래 버튼은 클릭 시 서버의 최신 완료 상태를 확인하고 FUZZING 단계로 이동합니다.</p><a class="button" href="/missions/fuzzing">FUZZING 단계로 이동</a></section>`
	if st.Completed["m4_pwn"] {
		body += handoffPanel("unlock_debug()가 발급한 실행별 해제 코드", "동일한 CC-317 기기 등록 파서 테스트 자료의 접근 키", "코드로 AFL++ 패키지를 열고 실제 충돌 입력 탐색", "", "")
	}
	a.render(w, r, "PWNABLE", body)
}

func (a *App) downloadLinuxDiagnostic(w http.ResponseWriter, r *http.Request) {
	if !a.store.Snapshot().Completed["m3_network"] {
		http.Error(w, "locked", 403)
		return
	}
	b, err := game.Artifact("codecure_diag_linux")
	if err != nil {
		http.Error(w, "Linux 대상이 없습니다", 404)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="codecure_diag_linux"`)
	w.Write(b)
}

func (a *App) pwnUnlock(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-CodeCure-Proof") != "stack-overflow-v1" {
		http.Error(w, "debug channel proof rejected", 403)
		return
	}
	st := a.store.Snapshot()
	values := game.ValuesFor(st)
	if !st.Completed["m3_network"] {
		http.Error(w, "network evidence is not verified", 409)
		return
	}
	_ = a.store.Complete("m4_pwn", "Stack BOF: 무결성 마커 덮어쓰기", "unlock_debug() 진단 자료 해제 코드")
	_ = a.store.AddMessage(game.UnlockedMessage{ID: "m-fuzz", From: "김민준 · IT 담당자", Subject: "CC-317 · 등록 파서 테스트 자료", Body: "unlock_debug 해제 코드는 E-0001 단말 등록에 사용된 device_parser 테스트 자료와 연결됩니다. 코드로 자료를 열고 AFL++를 WSL2/Linux에서 실행해 충돌 입력을 찾으세요.", At: time.Now()})
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	fmt.Fprintf(w, "DIAGNOSTIC MATERIAL CODE: %s\n", values.UnlockCode)
}

func (a *App) fuzzingMission(w http.ResponseWriter, r *http.Request) {
	st := a.store.Snapshot()
	if !st.Completed["m4_pwn"] {
		http.Error(w, "PWNABLE 미션을 먼저 완료하세요", 403)
		return
	}
	body := `<section class="page-head"><p class="eyebrow">MISSION 05 · AFL++ FUZZING</p><h1>기기 등록 파서 충돌 탐색</h1><p>정상 seed에서 시작해 AFL++가 실제 계측 대상의 충돌 입력을 찾도록 하세요.</p></section>`
	body += handoffPanel("진단 프로그램의 unlock_debug 해제 코드", "CC-317 등록 파이프라인의 device_parser 테스트 보관함을 여는 키", "AFL++ 충돌을 재현해 당시 프로세스·이벤트 증거 묶음 확보", "", "")
	body += `<div class="grid two"><section class="panel"><p class="eyebrow">MATERIAL VAULT</p><h2>퍼징 자료 해제</h2><p><code>unlock_debug()</code>이 출력한 실행별 해제 코드를 입력하면 AFL++ 계측 대상, seed, 실행 스크립트를 받습니다.</p><form class="stack" method="post" action="/api/fuzzing/package"><input name="code" placeholder="CC-..." required><button>codecure-fuzz.zip 다운로드</button></form></section><section class="panel"><p class="eyebrow">WINDOWS 11 PATH</p><h2>WSL2 Ubuntu 24.04</h2><p>AFL++는 Windows 네이티브로 검증하지 않았습니다. Windows 11에서는 WSL2 Ubuntu 24.04 x86-64 경로만 완료 검증했습니다. ZIP에 AFL++ 4.09c 실행 파일을 포함하므로 해당 환경에서는 추가 설치 없이 실행됩니다.</p></section></div><section class="panel"><p class="eyebrow">CRASH REPRODUCTION</p><h2>충돌 입력 제출</h2><p><code>findings/default/crashes/</code>의 입력을 <code>reproduce.sh</code>로 SIGSEGV 재현한 뒤 업로드하세요. 서버는 단일 고정 문자열이 아니라 레코드 구조와 취약 길이 조건을 검증합니다.</p><form class="stack" method="post" enctype="multipart/form-data" action="/api/fuzzing/verify"><input type="file" name="crash" required><button>충돌 입력 검증</button></form></section>`
	if st.Completed["m5_fuzz"] {
		body += handoffPanel("AFL++ crash input · device_parser SIGSEGV", "CC-317 등록 처리 중 같은 충돌을 재현해 증거 스냅샷 생성", "crash-evidence.zip에서 PID·게이트웨이·이벤트·등록 ID 연결", "/missions/dfir", "DFIR 미션 열기")
	}
	a.render(w, r, "AFL++ FUZZING", body)
}

func (a *App) downloadFuzzingPackage(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", 400)
		return
	}
	st := a.store.Snapshot()
	values := game.ValuesFor(st)
	if !st.Completed["m4_pwn"] {
		http.Error(w, "locked", 403)
		return
	}
	if subtle.ConstantTimeCompare([]byte(strings.TrimSpace(r.FormValue("code"))), []byte(values.UnlockCode)) != 1 {
		http.Error(w, "진단 자료 해제 코드가 올바르지 않습니다", 401)
		return
	}
	b, err := challengefuzz.BuildPackage()
	if err != nil {
		http.Error(w, "퍼징 패키지 생성 실패: "+err.Error(), 500)
		return
	}
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", `attachment; filename="codecure-fuzz.zip"`)
	w.Header().Set("Content-Length", fmt.Sprint(len(b)))
	w.Write(b)
}

func (a *App) verifyFuzzCrash(w http.ResponseWriter, r *http.Request) {
	st := a.store.Snapshot()
	if !st.Completed["m4_pwn"] {
		http.Error(w, "locked", 403)
		return
	}
	if err := r.ParseMultipartForm(1 << 20); err != nil {
		http.Error(w, "1MB 이하 충돌 입력이 필요합니다", 400)
		return
	}
	f, _, err := r.FormFile("crash")
	if err != nil {
		http.Error(w, "충돌 파일을 선택하세요", 400)
		return
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 1<<20))
	if err != nil {
		http.Error(w, "파일 읽기 실패", 400)
		return
	}
	ok, reason := challengefuzz.IsCrashInput(b)
	if !ok {
		http.Error(w, "충돌 조건 불일치: "+reason, 422)
		return
	}
	_ = a.store.Complete("m5_fuzz", "AFL++ 충돌 입력", "SIGSEGV 재현: "+reason, "crash-evidence.zip")
	_ = a.store.AddMessage(game.UnlockedMessage{ID: "m-dfir", From: "이서연 · 보안팀", Subject: "CC-317 · 충돌 시점 포렌식 증거", Body: "제출한 입력으로 device_parser 충돌이 재현되어 당시 스냅샷이 복구되었습니다. crash-evidence.zip에서 PID와 시각을 시작점으로 네트워크 연결, Event 4107, E-0001 등록 ID를 연결하세요.", At: time.Now()})
	http.Redirect(w, r, "/missions/dfir", http.StatusSeeOther)
}

func (a *App) dfirMission(w http.ResponseWriter, r *http.Request) {
	st := a.store.Snapshot()
	if !st.Completed["m5_fuzz"] {
		http.Error(w, "FUZZING 미션을 먼저 완료하세요", 403)
		return
	}
	body := `<section class="page-head"><p class="eyebrow">MISSION 06 · DFIR</p><h1>충돌 시점 증거 연결</h1><p>프로세스, 네트워크 연결, Windows 이벤트, 기기 레지스트리를 순서대로 대조하세요.</p></section>`
	body += handoffPanel("AFL++로 재현한 device_parser 충돌", "CC-317 / E-0001 등록 큐를 처리하던 시점의 포렌식 스냅샷", "PID → 10.17.8.25:8443 → Event 4107 → DEV 등록 ID 순서로 추적", "", "")
	body += `<div class="grid two"><section class="panel"><p class="eyebrow">FORENSIC BUNDLE</p><h2>crash-evidence.zip</h2><p>Volatility 스타일 출력과 이벤트 내보내기, 약 20대의 기기 레코드가 포함됩니다. 대용량 실제 메모리 이미지는 사용하지 않습니다.</p><a class="button" href="/missions/dfir/evidence">증거 묶음 다운로드</a></section><section class="panel"><p class="eyebrow">ANALYSIS ORDER</p><ol><li>crash_report의 PID</li><li>pslist의 프로세스</li><li>netscan의 원격 게이트웨이</li><li>같은 시각의 등록 이벤트</li><li>device_registry의 소유자</li></ol></section></div><section class="panel"><h2>회장 기기 등록 ID 제출</h2><p>모델명이 아니라 이벤트와 레지스트리를 연결한 등록 ID를 입력하세요.</p><form class="stack" method="post" action="/api/dfir/verify"><input name="registration_id" placeholder="DEV-..." required><button>등록 ID 검증</button></form></section>`
	if st.Completed["m6_dfir"] {
		values := game.ValuesFor(st)
		body += handoffPanel("Event 4107 등록 ID: "+values.RegistryID, "소유자 E-0001(상호)와 충돌 PID·게이트웨이가 모두 일치", "기기 관리 시스템에서 이 ID를 조회해 제조사와 정확한 모델 확인", "/device-management?id="+url.QueryEscape(values.RegistryID), "등록 자산 조회")
	}
	a.render(w, r, "DFIR", body)
}

func (a *App) downloadDFIREvidence(w http.ResponseWriter, r *http.Request) {
	st := a.store.Snapshot()
	if !st.Completed["m5_fuzz"] {
		http.Error(w, "locked", 403)
		return
	}
	b, err := challengedfir.BuildEvidence(st)
	if err != nil {
		http.Error(w, "증거 생성 실패: "+err.Error(), 500)
		return
	}
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", `attachment; filename="crash-evidence.zip"`)
	w.Header().Set("Content-Length", fmt.Sprint(len(b)))
	w.Write(b)
}

func (a *App) verifyDFIR(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", 400)
		return
	}
	st := a.store.Snapshot()
	if !st.Completed["m5_fuzz"] {
		http.Error(w, "locked", 403)
		return
	}
	values := game.ValuesFor(st)
	if subtle.ConstantTimeCompare([]byte(strings.ToUpper(strings.TrimSpace(r.FormValue("registration_id")))), []byte(strings.ToUpper(values.RegistryID))) != 1 {
		http.Error(w, "충돌 시각·PID·게이트웨이와 연결되는 등록 ID가 아닙니다", 422)
		return
	}
	_ = a.store.Complete("m6_dfir", "회장 기기 등록 ID")
	_ = a.store.AddMessage(game.UnlockedMessage{ID: "m-final", From: "상호 · 회장", Subject: "CC-317 · 최종 자산 확인", Body: "Event 4107에서 확보한 등록 ID는 제 직원번호 E-0001과 연결됩니다. 기기 관리 시스템에서 해당 ID를 조회하고 제조사와 정확한 모델명을 보고해 주세요.", At: time.Now()})
	http.Redirect(w, r, "/device-management?id="+url.QueryEscape(values.RegistryID), http.StatusSeeOther)
}

func (a *App) deviceManagement(w http.ResponseWriter, r *http.Request) {
	st := a.store.Snapshot()
	if !st.Completed["m6_dfir"] {
		a.render(w, r, "기기 관리", `<section class="panel danger"><p class="eyebrow">LOCKED</p><h1>기기 관리 시스템</h1><p>DFIR 분석으로 상호 회장의 등록 ID를 먼저 확인해야 합니다.</p></section>`)
		return
	}
	values := game.ValuesFor(st)
	query := strings.TrimSpace(r.URL.Query().Get("id"))
	body := `<section class="page-head"><p class="eyebrow">DEVICE MANAGEMENT</p><h1>기기 관리 시스템</h1><p>포렌식 증거에서 확보한 등록 ID로 자산 레코드를 조회합니다.</p></section><section class="panel"><form class="search" method="get"><input name="id" placeholder="DEV-..." value="` + template.HTMLEscapeString(query) + `" required><button>기기 조회</button></form></section>`
	if query != "" && strings.EqualFold(query, values.RegistryID) {
		body += handoffPanel("DFIR 등록 ID: "+values.RegistryID, "E-0001 상호 회장의 활성 스마트폰 자산 레코드와 일치", "조회된 제조사와 모델명을 최종 보안 보고서에 정확히 제출", "", "")
		body += fmt.Sprintf(`<section class="panel success"><p class="eyebrow">REGISTERED ASSET · %s</p><h2>%s %s</h2><div class="table"><div class="tr"><span>소유자</span><span>상호 · 회장</span><span>ACTIVE</span></div><div class="tr"><span>제조사</span><span>%s</span><span>SMARTPHONE</span></div><div class="tr"><span>모델</span><span>%s</span><span>VERIFIED</span></div></div></section><section class="panel"><p class="eyebrow">FINAL REPORT</p><h2>회장 스마트폰 기종 제출</h2><form class="stack" method="post" action="/api/final"><input name="manufacturer" placeholder="제조사" required><input name="model" placeholder="정확한 모델명" required><button>최종 보고 제출</button></form></section>`, template.HTMLEscapeString(values.RegistryID), template.HTMLEscapeString(values.FinalMaker), template.HTMLEscapeString(values.FinalModel), template.HTMLEscapeString(values.FinalMaker), template.HTMLEscapeString(values.FinalModel))
	} else if query != "" {
		body += `<section class="panel danger"><h2>레코드를 찾을 수 없습니다</h2><p>등록 ID의 철자와 DFIR 상관분석 결과를 다시 확인하세요.</p></section>`
	}
	a.render(w, r, "기기 관리", body)
}

func (a *App) verifyFinal(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", 400)
		return
	}
	st := a.store.Snapshot()
	if !st.Completed["m6_dfir"] {
		http.Error(w, "locked", 403)
		return
	}
	v := game.ValuesFor(st)
	norm := func(x string) string { return strings.ToLower(strings.Join(strings.Fields(strings.TrimSpace(x)), " ")) }
	if norm(r.FormValue("manufacturer")) != norm(v.FinalMaker) || norm(r.FormValue("model")) != norm(v.FinalModel) {
		http.Error(w, "제조사 또는 정확한 모델명이 일치하지 않습니다", 422)
		return
	}
	_ = a.store.Complete("m7_final", "최종 스마트폰 기종 확인")
	http.Redirect(w, r, "/completed", http.StatusSeeOther)
}

func (a *App) completedPage(w http.ResponseWriter, r *http.Request) {
	st := a.store.Snapshot()
	if !st.Completed["m7_final"] {
		http.Error(w, "최종 보고가 아직 완료되지 않았습니다", 403)
		return
	}
	v := game.ValuesFor(st)
	completed := 0
	for _, id := range []string{"m0_login", "m1_xss", "m2_admin", "m3_network", "m4_pwn", "m5_fuzz", "m6_dfir", "m7_final"} {
		if st.Completed[id] {
			completed++
		}
	}
	elapsed := time.Since(st.StartedAt).Round(time.Second)
	body := fmt.Sprintf(`<section class="completion"><p class="eyebrow">ALL OBJECTIVES CLEARED</p><h1>CODECURE SECURITY<br>TEST COMPLETED</h1><p class="final-device">%s · %s</p><div class="stats"><div><strong>%d / 8</strong><span>완료 미션</span></div><div><strong>%s</strong><span>총 플레이 시간</span></div><div><strong>%d</strong><span>사용한 힌트</span></div></div><p>상호 회장의 신규 스마트폰 자산을 정확히 식별했습니다.</p></section>`, template.HTMLEscapeString(v.FinalMaker), template.HTMLEscapeString(v.FinalModel), completed, elapsed, len(st.HintsUsed))
	body += `<section class="panel"><p class="eyebrow">CASE CLOSED · CC-317</p><h2>최종 증거 체인</h2>` + evidenceTrail(st) + `</section>`
	a.render(w, r, "MISSION COMPLETE", body)
}

func (a *App) useHint(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, ok := hintText[id]; !ok {
		http.Error(w, "unknown hint", 404)
		return
	}
	_ = a.store.UseHint(id)
	http.Redirect(w, r, "/hints#"+url.QueryEscape(id), http.StatusSeeOther)
}

func (a *App) operatorPage(w http.ResponseWriter, r *http.Request) {
	page(w, nil, "운영자 구제", `<main class="login-wrap"><section class="login-card"><div class="brand-mark">OP</div><p class="eyebrow">INSTRUCTOR RESCUE</p><h1>운영자 구제</h1><p class="muted">서버 콘솔에 표시된 실행별 운영자 코드를 사용합니다. 이 기능 사용은 진행 증거에 기록됩니다.</p><form method="post" action="/operator/rescue"><label>운영자 코드<input name="code" required></label><label>구제 단계<select name="stage"><option value="xss">관리자 XSS 세션 획득</option><option value="admin">담당자 세션 재사용</option><option value="network">NETWORK 완료</option><option value="pwn">PWNABLE 완료</option><option value="fuzz">FUZZING 완료</option><option value="dfir">DFIR 완료</option></select></label><button>구제 적용</button></form></section></main>`)
}

func (a *App) operatorRescue(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", 400)
		return
	}
	if subtle.ConstantTimeCompare([]byte(strings.ToUpper(strings.TrimSpace(r.FormValue("code")))), []byte(a.operatorCode)) != 1 {
		http.Error(w, "운영자 코드가 올바르지 않습니다", 403)
		return
	}
	stage := r.FormValue("stage")
	order := []string{"m1_xss", "m2_admin", "m3_network", "m4_pwn", "m5_fuzz", "m6_dfir"}
	limit := map[string]int{"xss": 0, "admin": 1, "network": 2, "pwn": 3, "fuzz": 4, "dfir": 5}[stage]
	if _, ok := map[string]bool{"xss": true, "admin": true, "network": true, "pwn": true, "fuzz": true, "dfir": true}[stage]; !ok {
		http.Error(w, "unknown stage", 400)
		return
	}
	for i := 0; i <= limit; i++ {
		_ = a.store.Complete(order[i], "운영자 구제 기능 사용: "+stage)
	}
	values := game.ValuesFor(a.store.Snapshot())
	if limit >= 1 {
		a.setSessionCookie(w, a.adminSessionToken)
	}
	target := map[string]string{"xss": "/helpdesk/review?q=CC-317", "admin": "/admin", "network": "/missions/pwnable", "pwn": "/missions/fuzzing", "fuzz": "/missions/dfir", "dfir": "/device-management"}[stage]
	extra := `<p>담당자 검토 세션: <code>cc_review_session=` + template.HTMLEscapeString(a.adminSessionToken) + `</code></p>`
	if limit >= 3 {
		extra += `<p>진단 자료 해제 코드: <code>` + template.HTMLEscapeString(values.UnlockCode) + `</code></p>`
	}
	if limit >= 5 {
		extra += `<p>회장 기기 등록 ID: <code>` + template.HTMLEscapeString(values.RegistryID) + `</code></p>`
	}
	page(w, nil, "구제 적용 완료", `<main class="login-wrap"><section class="login-card"><div class="brand-mark">OP</div><p class="eyebrow">RESCUE APPLIED</p><h1>구제 적용 완료</h1>`+extra+`<a class="button" href="`+target+`">게임으로 돌아가기</a></section></main>`)
}

var hintText = map[string]string{
	"m1-1": "메신저의 CC-317을 일반 IT 검색에서 찾고, 검색 결과에 노출된 관리자 검토 미리보기를 여세요.",
	"m1-2": "검토 기록 검색에 <script>alert(document.cookie)</script>를 넣으세요. 레거시 담당자 보기 세션은 이 경로에서 JavaScript로 읽힙니다.",
	"m2-1": "XSS 대화상자에 표시된 cc_review_session 전체 또는 64자리 토큰 값을 복사하세요.",
	"m2-2": "같은 화면의 담당자 세션 확인란에 값을 붙여 넣으세요. 서버가 현재 활성 it_admin 세션과 직접 대조합니다.",
	"m3-1": "Wireshark에서 HTTP 트래픽과 Content-Disposition 응답 헤더를 중심으로 보세요.",
	"m3-2": "File → Export Objects → HTTP에서 PE 실행 파일(.exe)을 저장한 뒤 포털에 업로드하세요.",
	"m4-1": "먼저 프로그램 메뉴 1을 선택하세요. 이 바이너리에 컴파일된 description과 integrity_marker의 실제 필드 오프셋이 표시됩니다.",
	"m4-2": "메뉴 2에서 A 16개부터 시작해 16개씩 늘려 보세요. 매번 표시되는 Distance to marker boundary가 0에 가까워지는 과정을 관찰하면 필요한 길이를 알 수 있습니다.",
	"m5-1": "정상 seed의 6~7번 바이트는 little-endian payload length입니다.",
	"m5-2": "WSL2에서 run_afl.sh를 실행하고 findings/default/crashes의 id: 파일을 reproduce.sh에 전달하세요.",
	"m6-1": "crash_report의 PID와 시각을 먼저 적고 pslist와 netscan에서 같은 PID만 따라가세요.",
	"m6-2": "event_logs.csv에서 시각, parser_pid, gateway 10.17.8.25가 모두 일치하는 4107 이벤트의 ID를 찾으세요.",
	"m7-1": "DFIR에서 얻은 등록 ID를 기기 관리 시스템 검색창에 그대로 입력하세요.",
	"m7-2": "조회 결과의 manufacturer와 model 값을 공백·숫자까지 정확히 최종 보고서에 입력하세요.",
}

func (a *App) hintsPage(w http.ResponseWriter, r *http.Request) {
	st := a.store.Snapshot()
	names := []string{"관리자 Reflected XSS", "담당자 세션 재사용", "NETWORK", "PWNABLE", "AFL++ FUZZING", "DFIR", "FINAL"}
	var b strings.Builder
	b.WriteString(`<section class="page-head"><p class="eyebrow">FIELD MANUAL</p><h1>미션 힌트</h1><p>힌트를 열면 사용 횟수에 기록됩니다. 각 미션에 방향 힌트와 도구 힌트가 하나씩 있습니다.</p></section>`)
	for i, name := range names {
		fmt.Fprintf(&b, `<section class="panel"><p class="eyebrow">MISSION %02d</p><h2>%s</h2><div class="grid two">`, i+1, name)
		for n := 1; n <= 2; n++ {
			id := fmt.Sprintf("m%d-%d", i+1, n)
			text := hintText[id]
			if st.HintsUsed[id] {
				fmt.Fprintf(&b, `<div class="hint open"><strong>힌트 %d</strong><p>%s</p></div>`, n, template.HTMLEscapeString(text))
			} else {
				fmt.Fprintf(&b, `<form class="hint" method="post" action="/api/hints/%s"><strong>힌트 %d</strong><p>아직 열지 않았습니다.</p><button>힌트 열기</button></form>`, id, n)
			}
		}
		b.WriteString(`</div></section>`)
	}
	a.render(w, r, "힌트", b.String())
}

func (a *App) render(w http.ResponseWriter, r *http.Request, title, body string) {
	s, _ := a.current(r)
	page(w, &renderContext{Session: s, State: a.store.Snapshot()}, title, body)
}

type renderContext struct {
	Session session
	State   game.State
}

func page(w http.ResponseWriter, ctx *renderContext, title, body string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	nav := ""
	if ctx != nil {
		admin := ctx.Session.Role == "admin"
		nav = `<aside><a class="logo" href="/dashboard"><span>CC</span><b>CodeCure</b></a><nav><a href="/dashboard">⌂ 대시보드</a><a href="/employees">◉ 직원 목록</a><a href="/messages">✉ 메신저</a><a href="/board">▤ 게시판</a><a href="/helpdesk/search">⌕ IT 지원센터</a><a href="/hints">? 미션 힌트</a>`
		if admin {
			nav += `<a href="/admin">◆ 관리자</a><a href="/admin/audit">▥ 감사 기록</a>`
		}
		nav += `</nav><div class="profile"><span>` + template.HTMLEscapeString(ctx.Session.Name) + `</span><small>` + strings.ToUpper(ctx.Session.Role) + `</small><form method="post" action="/logout"><button>로그아웃</button></form></div></aside>`
	}
	fmt.Fprintf(w, `<!doctype html><html lang="ko"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>%s · CodeCure</title><link rel="stylesheet" href="/static/style.css"></head><body>%s<div class="app"><header><span class="secure">● LOCAL SECURE</span><span>%s</span></header><main>%s</main></div></body></html>`, template.HTMLEscapeString(title), nav, time.Now().Format("2006.01.02 15:04"), body)
}

func objective(s game.State) string {
	if !s.Completed["m1_xss"] {
		return "CC-317 담당자 검토 흐름 조사"
	}
	if !s.Completed["m2_admin"] {
		return "검토 화면에서 담당자 세션 재사용"
	}
	if !s.Completed["m3_network"] {
		return "PCAP에서 진단 실행 파일 추출"
	}
	if !s.Completed["m4_pwn"] {
		return "Stack BOF로 무결성 마커 덮기"
	}
	if !s.Completed["m5_fuzz"] {
		return "AFL++로 충돌 입력 탐색"
	}
	if !s.Completed["m6_dfir"] {
		return "충돌 증거 DFIR 상관분석"
	}
	if !s.Completed["m7_final"] {
		return "기기 관리 시스템 최종 조회"
	}
	return "보안 테스트 완료"
}
func objectiveDetail(s game.State) string {
	if !s.Completed["m1_xss"] {
		return "담당자 검토 기록 검색의 Reflected XSS로 경로 제한 검토 세션을 확인하세요."
	}
	if !s.Completed["m2_admin"] {
		return "XSS 대화상자의 cc_review_session을 같은 화면의 세션 확인란에 제출하세요."
	}
	if !s.Completed["m3_network"] {
		return "감사 PCAP의 HTTP 객체를 내보내고 추출한 PE 파일을 검증하세요."
	}
	if !s.Completed["m4_pwn"] {
		return "64바이트 기기 설명 버퍼보다 긴 입력으로 인접 무결성 마커를 덮어쓰세요."
	}
	if !s.Completed["m5_fuzz"] {
		return "해제한 자료를 WSL2에서 AFL++로 실행하고 SIGSEGV 입력을 제출하세요."
	}
	if !s.Completed["m6_dfir"] {
		return "PID, 연결, 이벤트 시각을 연결해 회장 기기 등록 ID를 찾으세요."
	}
	if !s.Completed["m7_final"] {
		return "등록 ID 조회 결과의 제조사와 정확한 모델명을 제출하세요."
	}
	return "모든 조사 목표가 완료되었습니다."
}
func objectiveLink(s game.State) string {
	if !s.Completed["m1_xss"] {
		return "/messages"
	}
	if !s.Completed["m2_admin"] {
		return "/helpdesk/review?q=CC-317"
	}
	if !s.Completed["m3_network"] {
		return "/admin/audit"
	}
	if !s.Completed["m4_pwn"] {
		return "/missions/pwnable"
	}
	if !s.Completed["m5_fuzz"] {
		return "/missions/fuzzing"
	}
	if !s.Completed["m6_dfir"] {
		return "/missions/dfir"
	}
	if !s.Completed["m7_final"] {
		return "/device-management"
	}
	return "/completed"
}
func progressHTML(s game.State) string {
	ids := []string{"m0_login", "m1_xss", "m2_admin", "m3_network", "m4_pwn", "m5_fuzz", "m6_dfir", "m7_final"}
	names := []string{"입사", "관리자 XSS", "세션 재사용", "NETWORK", "PWNABLE", "FUZZING", "DFIR", "FINAL"}
	var b strings.Builder
	for i, id := range ids {
		cl := ""
		mark := "○"
		if s.Completed[id] {
			cl = "done"
			mark = "✓"
		}
		fmt.Fprintf(&b, `<div class="progress %s"><span>%s</span><b>%02d</b><p>%s</p></div>`, cl, mark, i, names[i])
	}
	return b.String()
}

func handoffPanel(evidence, meaning, next, href, cta string) string {
	escape := template.HTMLEscapeString
	var b strings.Builder
	b.WriteString(`<section class="handoff"><div class="handoff-head"><p class="eyebrow">EVIDENCE HANDOFF</p><h2>다음 분석으로 이어지는 단서</h2></div><div class="handoff-grid">`)
	items := [][2]string{{"확보한 증거", evidence}, {"이 증거의 의미", meaning}, {"다음 행동", next}}
	for i, item := range items {
		fmt.Fprintf(&b, `<div class="handoff-step"><span>%02d · %s</span><strong>%s</strong></div>`, i+1, escape(item[0]), escape(item[1]))
	}
	b.WriteString(`</div>`)
	if href != "" && cta != "" {
		fmt.Fprintf(&b, `<a class="button" href="%s">%s</a>`, escape(href), escape(cta))
	}
	b.WriteString(`</section>`)
	return b.String()
}

func evidenceTrail(s game.State) string {
	v := game.ValuesFor(s)
	steps := []struct {
		id, title, detail string
	}{
		{"m0_login", "문의 CC-317", "상호 회장 · 신규 단말 · 담당자 김민준"},
		{"m1_xss", "담당자 검토 세션", "Reflected XSS → cc_review_session"},
		{"m2_admin", "보안 감사 기록", "it_admin 재사용 → it_audit.pcapng"},
		{"m3_network", "HTTP 다운로드 객체", v.ArtifactName},
		{"m4_pwn", "진단 자료 해제", "Stack BOF → 실행별 자료 코드"},
		{"m5_fuzz", "파서 충돌 증거", "AFL++ crash → crash-evidence.zip"},
		{"m6_dfir", "회장 등록 자산", "Event 4107 → " + v.RegistryID},
		{"m7_final", "최종 기기 식별", v.FinalMaker + " " + v.FinalModel},
	}
	currentFound := false
	var b strings.Builder
	b.WriteString(`<div class="trail">`)
	for i, step := range steps {
		class, mark, detail := "locked", "·", "이전 증거를 확보하면 열립니다"
		if s.Completed[step.id] {
			class, mark, detail = "done", "✓", step.detail
		} else if !currentFound {
			class, mark, detail, currentFound = "current", "→", "현재 조사 단계", true
		}
		fmt.Fprintf(&b, `<div class="trail-row %s"><span class="trail-mark">%s</span><b>%02d</b><div><strong>%s</strong><small>%s</small></div></div>`, class, mark, i, template.HTMLEscapeString(step.title), template.HTMLEscapeString(detail))
	}
	b.WriteString(`</div>`)
	return b.String()
}

func randomToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func (a *App) style(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	io.WriteString(w, stylesheet)
}

func init() { log.SetFlags(log.LstdFlags | log.Lmsgprefix); log.SetPrefix("[codecure] ") }
