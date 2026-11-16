package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"codecure-inside-job/internal/game"
	"codecure-inside-job/internal/portal"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:8087", "local listen address")
	dataDir := flag.String("data-dir", "", "directory for local game progress (default: data next to the executable)")
	noBrowser := flag.Bool("no-browser", false, "do not open the participant browser")
	flag.Parse()

	if host, _, ok := splitHostPort(*listen); !ok || host != "127.0.0.1" {
		log.Fatal("보안을 위해 -listen은 127.0.0.1:<port> 형식만 허용됩니다")
	}
	selectedDataDir := *dataDir
	if selectedDataDir == "" {
		executable, err := os.Executable()
		if err != nil {
			log.Fatalf("실행 파일 위치를 확인할 수 없습니다: %v", err)
		}
		selectedDataDir = filepath.Join(filepath.Dir(executable), "data")
	}
	absData, err := filepath.Abs(selectedDataDir)
	if err != nil {
		log.Fatal(err)
	}
	store, err := game.Open(absData)
	if err != nil {
		log.Fatalf("진행 상태를 열 수 없습니다: %v", err)
	}
	app, err := portal.New(*listen, store)
	if err != nil {
		log.Fatal(err)
	}

	url := "http://" + *listen + "/login"
	fmt.Println("====================================================")
	fmt.Println(" CODECURE: INSIDE JOB")
	fmt.Println(" 로컬 게임 주소:", url)
	fmt.Println(" 데이터 폴더:", absData)
	fmt.Println(" 운영자 구제 코드:", app.OperatorCode(), "(/operator)")
	fmt.Println(" 서버는 127.0.0.1에만 바인딩됩니다.")
	fmt.Println("====================================================")

	if !*noBrowser {
		go func() {
			time.Sleep(700 * time.Millisecond)
			_ = openBrowser(url)
		}()
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	errCh := make(chan error, 1)
	go func() { errCh <- app.ListenAndServe() }()
	select {
	case err := <-errCh:
		if err != nil {
			log.Fatal(err)
		}
	case <-ctx.Done():
		fmt.Println("\n로컬 게임 서버를 안전하게 종료합니다…")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := app.Shutdown(shutdownCtx); err != nil {
			log.Printf("종료 중 오류: %v", err)
		}
	}
}

func splitHostPort(addr string) (string, string, bool) {
	for i := len(addr) - 1; i >= 0; i-- {
		if addr[i] == ':' {
			return addr[:i], addr[i+1:], i > 0 && i < len(addr)-1
		}
	}
	return "", "", false
}

func openBrowser(url string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	case "darwin":
		cmd = exec.Command("open", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Start()
}
