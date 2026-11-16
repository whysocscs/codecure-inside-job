package dfir

import (
	"archive/zip"
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io/fs"
	"time"

	"codecure-inside-job/internal/game"
)

type Device struct {
	RegistrationID string `json:"registration_id"`
	Owner          string `json:"owner"`
	EmployeeID     string `json:"employee_id"`
	Category       string `json:"category"`
	Manufacturer   string `json:"manufacturer"`
	Model          string `json:"model"`
	EnrolledAt     string `json:"enrolled_at"`
	Status         string `json:"status"`
}

func Registry(st game.State) []Device {
	v := game.ValuesFor(st)
	t := st.CrashTime.In(time.FixedZone("KST", 9*60*60))
	devices := []Device{
		{"DEV-a10021", "김민준", "E-0137", "smartphone", "Samsung", "Galaxy S25", t.Add(-48 * time.Hour).Format(time.RFC3339), "active"},
		{"DEV-a10022", "이서연", "E-0204", "smartphone", "Samsung", "Galaxy S25+", t.Add(-72 * time.Hour).Format(time.RFC3339), "active"},
		{"DEV-a10023", "박지훈", "E-0188", "smartphone", "Samsung", "Galaxy S24 Ultra", t.Add(-96 * time.Hour).Format(time.RFC3339), "active"},
		{"DEV-b20031", "윤도현", "E-0211", "smartphone", "Google", "Pixel 10", t.Add(-30 * time.Hour).Format(time.RFC3339), "active"},
		{"DEV-b20032", "정다은", "E-0162", "smartphone", "Google", "Pixel 10 Pro XL", t.Add(-64 * time.Hour).Format(time.RFC3339), "active"},
		{"DEV-b20033", "한지우", "E-0149", "smartphone", "Google", "Pixel 9 Pro", t.Add(-120 * time.Hour).Format(time.RFC3339), "active"},
		{"DEV-c30041", "최유진", "E-0115", "smartphone", "Apple", "iPhone 17", t.Add(-52 * time.Hour).Format(time.RFC3339), "active"},
		{"DEV-c30042", "오세훈", "E-0193", "smartphone", "Apple", "iPhone 17 Pro Max", t.Add(-80 * time.Hour).Format(time.RFC3339), "active"},
		{"DEV-c30043", "김민준", "E-0137", "smartphone", "Apple", "iPhone 16 Pro", t.Add(-200 * time.Hour).Format(time.RFC3339), "active"},
		{"DEV-d40011", "박지훈", "E-0188", "laptop", "Lenovo", "ThinkPad T14 Gen 6", t.Add(-300 * time.Hour).Format(time.RFC3339), "active"},
		{"DEV-d40012", "이서연", "E-0204", "laptop", "Dell", "Latitude 7450", t.Add(-320 * time.Hour).Format(time.RFC3339), "active"},
		{"DEV-d40013", "최유진", "E-0115", "laptop", "HP", "EliteBook 840 G11", t.Add(-280 * time.Hour).Format(time.RFC3339), "active"},
		{"DEV-e50011", "정다은", "E-0162", "tablet", "Apple", "iPad Air 13-inch (M3)", t.Add(-160 * time.Hour).Format(time.RFC3339), "active"},
		{v.RegistryID, "상호", "E-0001", "smartphone", v.FinalMaker, v.FinalModel, t.Add(-2 * time.Second).Format(time.RFC3339), "active"},
		{"DEV-e50013", "윤도현", "E-0211", "tablet", "Samsung", "Galaxy Tab S10+", t.Add(-170 * time.Hour).Format(time.RFC3339), "active"},
		{"DEV-f60011", "한지우", "E-0149", "security-key", "Yubico", "YubiKey 5C NFC", t.Add(-400 * time.Hour).Format(time.RFC3339), "active"},
		{"DEV-f60012", "오세훈", "E-0193", "smartphone", "Samsung", "Galaxy Z Fold7", t.Add(-40 * time.Hour).Format(time.RFC3339), "active"},
		{"DEV-f60013", "김민준", "E-0137", "tablet", "Google", "Pixel Tablet 2", t.Add(-140 * time.Hour).Format(time.RFC3339), "maintenance"},
		{"DEV-f60014", "박지훈", "E-0188", "smartphone", "Apple", "iPhone 17 Air", t.Add(-28 * time.Hour).Format(time.RFC3339), "active"},
		{"DEV-f60015", "최유진", "E-0115", "smartphone", "Samsung", "Galaxy S25 Ultra", t.Add(-260 * time.Hour).Format(time.RFC3339), "retired"},
	}
	return devices
}

func BuildEvidence(st game.State) ([]byte, error) {
	v := game.ValuesFor(st)
	kst := time.FixedZone("KST", 9*60*60)
	t := st.CrashTime.In(kst)
	crash := map[string]any{
		"report_version": "2.1", "host": "CC-IT-WS17", "os": "Windows 11 Enterprise 24H2",
		"timestamp": t.Format(time.RFC3339), "process": "device_parser.exe", "pid": st.CrashPID,
		"exception": "0xC0000005 ACCESS_VIOLATION", "fault_module": "device_parser.exe+0x17A4",
		"input_source": "C:\\ProgramData\\CodeCure\\queue\\pending_record.bin",
		"case_id":      "CC-317", "subject_employee": "E-0001", "pipeline": "device-enrollment",
	}
	crashJSON, _ := json.MarshalIndent(crash, "", "  ")
	registryJSON, _ := json.MarshalIndent(map[string]any{"exported_at": t.Add(4 * time.Minute).Format(time.RFC3339), "records": Registry(st)}, "", "  ")
	pslist := fmt.Sprintf(`Volatility 3 Framework 2.8.0
PID   PPID  ImageFileName       Offset(V)          Threads Handles SessionId Wow64 CreateTime
4     0     System              0xe109c1280040     164     -       N/A       False  %s
732   4     smss.exe            0xe109c1a14080     2       53      N/A       False  %s
1012  904   csrss.exe           0xe109c1d2a080     12      612     1         False  %s
1488  1140  svchost.exe         0xe109c22bf080     18      334     0         False  %s
2840  1488  DeviceEnrollSvc.exe 0xe109c32de080     9       202     0         False  %s
%d  2840  device_parser.exe   0xe109c48aa080     1       41      0         False  %s
4372  1488  SearchIndexer.exe   0xe109c4a12080     15      681     0         False  %s
5120  1488  OneDrive.exe        0xe109c4b9d080     24      904     1         False  %s
`, t.Add(-6*time.Hour).Format("2006-01-02 15:04:05 MST"), t.Add(-6*time.Hour).Format("2006-01-02 15:04:05 MST"), t.Add(-5*time.Hour).Format("2006-01-02 15:04:05 MST"), t.Add(-5*time.Hour).Format("2006-01-02 15:04:05 MST"), t.Add(-22*time.Minute).Format("2006-01-02 15:04:05 MST"), st.CrashPID, t.Add(-3*time.Second).Format("2006-01-02 15:04:05 MST"), t.Add(-2*time.Hour).Format("2006-01-02 15:04:05 MST"), t.Add(-4*time.Hour).Format("2006-01-02 15:04:05 MST"))
	netscan := fmt.Sprintf(`Volatility 3 Framework 2.8.0
Offset             Proto  LocalAddr                 ForeignAddr              State        PID   Owner                 Created
0xe109c33a4b20     TCPv4  10.17.3.24:49712          10.17.8.20:443           ESTABLISHED  5120  OneDrive.exe          %s
0xe109c42c1120     TCPv4  10.17.3.24:%d          10.17.8.25:8443          ESTABLISHED  %d  device_parser.exe     %s
0xe109c501c920     TCPv4  10.17.3.24:49833          10.17.8.30:9200          CLOSED       1488  svchost.exe           %s
0xe109c518d120     UDPv4  0.0.0.0:5353               *:*                      N/A          1488  svchost.exe           %s
`, t.Add(-2*time.Minute).Format("2006-01-02 15:04:05 MST"), st.CrashPort, st.CrashPID, t.Add(-2*time.Second).Format("2006-01-02 15:04:05 MST"), t.Add(-30*time.Second).Format("2006-01-02 15:04:05 MST"), t.Add(-5*time.Minute).Format("2006-01-02 15:04:05 MST"))
	var eventBuf bytes.Buffer
	cw := csv.NewWriter(&eventBuf)
	_ = cw.Write([]string{"EventTime", "EventID", "Provider", "Level", "Message"})
	events := [][]string{
		{t.Add(-48 * time.Second).Format(time.RFC3339), "4103", "CodeCure-DeviceEnroll", "Information", "Inventory sync completed: 18 records; gateway=10.17.8.25"},
		{t.Add(-12 * time.Second).Format(time.RFC3339), "4106", "CodeCure-DeviceEnroll", "Information", "Registration queued: ID=DEV-a10021; owner=E-0137; gateway=10.17.8.25"},
		{t.Add(-3 * time.Second).Format(time.RFC3339), "1001", "Windows Error Reporting", "Information", fmt.Sprintf("Application launch tracked: process=device_parser.exe; pid=%d", st.CrashPID)},
		{t.Add(-2 * time.Second).Format(time.RFC3339), "4107", "CodeCure-DeviceEnroll", "Information", fmt.Sprintf("Registration accepted: ID=%s; owner=E-0001; gateway=10.17.8.25; parser_pid=%d", v.RegistryID, st.CrashPID)},
		{t.Format(time.RFC3339), "1000", "Application Error", "Error", fmt.Sprintf("Faulting application device_parser.exe, PID %d, exception 0xc0000005", st.CrashPID)},
		{t.Add(1 * time.Second).Format(time.RFC3339), "1001", "Windows Error Reporting", "Information", fmt.Sprintf("Crash report queued for PID %d", st.CrashPID)},
		{t.Add(17 * time.Second).Format(time.RFC3339), "4107", "CodeCure-DeviceEnroll", "Information", "Registration accepted: ID=DEV-c30041; owner=E-0115; gateway=10.17.8.26; parser_pid=4551"},
		{t.Add(31 * time.Second).Format(time.RFC3339), "4108", "CodeCure-DeviceEnroll", "Warning", "Retry scheduled: ID=DEV-b20032; gateway=10.17.8.27"},
	}
	for _, row := range events {
		_ = cw.Write(row)
	}
	cw.Flush()
	guide := []byte("CODECURE DFIR EVIDENCE\n\nCASE HANDOFF\n- 이 묶음은 AFL++로 재현한 CC-317 / E-0001 device-enrollment 충돌 시점의 스냅샷입니다.\n- 모델명을 추측하지 말고 아래 증거 순서로 단일 등록 레코드를 확정하세요.\n\n1. crash_report.json에서 PID와 충돌 시각 확인\n2. pslist.txt에서 프로세스 계보 확인\n3. netscan.txt에서 같은 PID의 원격 게이트웨이 확인\n4. event_logs.csv에서 시각/PID/게이트웨이를 함께 대조\n5. 얻은 등록 ID를 device_registry.json에서 검색\n6. 소유자 E-0001(상호)인지 확인한 뒤 웹 포털 기기 관리 시스템에 등록 ID 제출\n")
	files := []struct {
		name string
		data []byte
	}{{"crash-evidence/crash_report.json", crashJSON}, {"crash-evidence/pslist.txt", []byte(pslist)}, {"crash-evidence/netscan.txt", []byte(netscan)}, {"crash-evidence/event_logs.csv", eventBuf.Bytes()}, {"crash-evidence/device_registry.json", registryJSON}, {"crash-evidence/README_KO.txt", guide}}
	var out bytes.Buffer
	zw := zip.NewWriter(&out)
	for _, f := range files {
		h := &zip.FileHeader{Name: f.name, Method: zip.Deflate}
		h.SetMode(fs.FileMode(0o644))
		h.SetModTime(time.Unix(1700000000, 0))
		w, err := zw.CreateHeader(h)
		if err != nil {
			return nil, err
		}
		if _, err = w.Write(f.data); err != nil {
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}
