package game

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type State struct {
	Version   int               `json:"version"`
	CreatedAt time.Time         `json:"created_at"`
	StartedAt time.Time         `json:"started_at"`
	Completed map[string]bool   `json:"completed"`
	HintsUsed map[string]bool   `json:"hints_used"`
	Evidence  []string          `json:"evidence"`
	Seed      string            `json:"challenge_seed"`
	CrashPID  int               `json:"crash_pid"`
	CrashPort int               `json:"crash_port"`
	CrashTime time.Time         `json:"crash_time"`
	Messages  []UnlockedMessage `json:"messages"`
}

type RuntimeValues struct {
	AuditID, UnlockCode, RegistryID, ArtifactName string
	FinalMaker, FinalModel                        string
}

func ValuesFor(st State) RuntimeValues {
	derive := func(label string, n int) string {
		d := sha256.Sum256([]byte(st.Seed + "|" + label))
		return hex.EncodeToString(d[:])[:n]
	}
	decode := func(encoded []byte) string {
		out := make([]byte, len(encoded))
		for i, b := range encoded {
			out[i] = b ^ 0x5a
		}
		return string(out)
	}
	return RuntimeValues{
		AuditID: "AUD-" + derive("audit", 8), UnlockCode: "CC-" + derive("unlock", 10),
		RegistryID: "DEV-" + derive("registry", 12), ArtifactName: "ccdiag-" + derive("artifact", 8) + ".exe",
		// The fixed target is reconstructed at runtime so the public binary does
		// not reveal the exact model through a basic plaintext string search.
		FinalMaker: decode([]byte{0x09, 0x3b, 0x37, 0x29, 0x2f, 0x34, 0x3d}),
		FinalModel: decode([]byte{0x1d, 0x3b, 0x36, 0x3b, 0x22, 0x23, 0x7a, 0x09, 0x68, 0x6c}),
	}
}

type UnlockedMessage struct {
	ID      string    `json:"id"`
	From    string    `json:"from"`
	Subject string    `json:"subject"`
	Body    string    `json:"body"`
	At      time.Time `json:"at"`
}

type Store struct {
	mu      sync.RWMutex
	dir     string
	file    string
	state   State
	started time.Time
}

const CurrentVersion = 4

func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &Store{dir: dir, file: filepath.Join(dir, "progress.json"), started: time.Now()}
	b, err := os.ReadFile(s.file)
	if err == nil {
		if err := json.Unmarshal(b, &s.state); err != nil {
			return nil, fmt.Errorf("손상된 progress.json: %w", err)
		}
		s.ensureMaps()
		changed := false
		if s.state.Seed == "" {
			s.state.Seed = randomHex(32)
			changed = true
		}
		if s.state.Version < CurrentVersion {
			delete(s.state.Completed, "m1_xss")
			delete(s.state.Completed, "m2_admin")
			delete(s.state.Completed, "m1_admin")
			delete(s.state.Completed, "m2_xss")
			delete(s.state.HintsUsed, "m1-1")
			delete(s.state.HintsUsed, "m1-2")
			delete(s.state.HintsUsed, "m2-1")
			delete(s.state.HintsUsed, "m2-2")
			s.state.Version = CurrentVersion
			s.state.Messages = initialMessages(s.state.CreatedAt)
			s.state.Evidence = filterLegacyWebEvidence(s.state.Evidence)
			changed = true
		}
		if changed {
			if err := s.saveLocked(); err != nil {
				return nil, err
			}
		}
		return s, nil
	}
	if !os.IsNotExist(err) {
		return nil, err
	}
	now := time.Now().UTC()
	s.state = State{
		Version: CurrentVersion, CreatedAt: now, StartedAt: now,
		Completed: map[string]bool{}, HintsUsed: map[string]bool{},
		Seed: randomHex(32), CrashPID: 4200 + randomInt(500),
		CrashPort: 49152 + randomInt(9000), CrashTime: now.Add(37 * time.Minute).Truncate(time.Second),
	}
	s.state.Messages = initialMessages(now)
	if err := s.saveLocked(); err != nil {
		return nil, err
	}
	return s, nil
}

func initialMessages(now time.Time) []UnlockedMessage {
	return []UnlockedMessage{
		{ID: "m-welcome", From: "최유진 · 인사팀", Subject: "CodeCure 입사를 환영합니다", Body: "newhire01 계정이 발급되었습니다. 보안 규정을 확인하고 모의 침투 업무를 시작해 주세요.", At: now},
		{ID: "m-session", From: "김민준 · IT 담당자", Subject: "회장 신규 단말 검토 요청", Body: "회장님 새 스마트폰 등록 관련 문의번호는 CC-317입니다. IT 지원센터의 레거시 담당자 검토 기록에서 등록 전 진단 내역을 확인해 주세요.", At: now.Add(2 * time.Minute)},
	}
}

func filterLegacyWebEvidence(items []string) []string {
	legacy := map[string]bool{
		"관리자 브라우저 JavaScript 실행":    true,
		"관리자 브라우저 Reflected XSS":    true,
		"alert(document.cookie) 실행": true,
		"가상 관리자 세션 토큰":              true,
		"가상 관리자 세션 획득":              true,
		"관리자 권한 재사용":                true,
		"담당자 관리자 세션 검증 및 재사용":       true,
		"/admin 접근":                 true,
		"서명 없는 Base64 권한 쿠키 변조":     true,
		"관리자 감사 검색 Reflected XSS":   true,
	}
	out := items[:0]
	for _, item := range items {
		if !legacy[item] {
			out = append(out, item)
		}
	}
	return out
}

func (s *Store) ensureMaps() {
	if s.state.Completed == nil {
		s.state.Completed = map[string]bool{}
	}
	if s.state.HintsUsed == nil {
		s.state.HintsUsed = map[string]bool{}
	}
}

func (s *Store) Snapshot() State {
	s.mu.RLock()
	defer s.mu.RUnlock()
	b, _ := json.Marshal(s.state)
	var out State
	_ = json.Unmarshal(b, &out)
	return out
}

func (s *Store) Complete(id string, evidence ...string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.state.Completed[id] = true
	for _, item := range evidence {
		seen := false
		for _, old := range s.state.Evidence {
			if old == item {
				seen = true
				break
			}
		}
		if !seen {
			s.state.Evidence = append(s.state.Evidence, item)
		}
	}
	return s.saveLocked()
}

func (s *Store) AddMessage(m UnlockedMessage) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, old := range s.state.Messages {
		if old.ID == m.ID {
			return nil
		}
	}
	s.state.Messages = append(s.state.Messages, m)
	return s.saveLocked()
}

func (s *Store) UseHint(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.state.HintsUsed[id] = true
	return s.saveLocked()
}

func (s *Store) Elapsed() time.Duration {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return time.Since(s.state.StartedAt)
}

func (s *Store) Dir() string { return s.dir }

func (s *Store) saveLocked() error {
	b, err := json.MarshalIndent(s.state, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.file + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.file)
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func randomInt(max int) int {
	if max <= 1 {
		return 0
	}
	b := make([]byte, 2)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return (int(b[0])<<8 | int(b[1])) % max
}
