package main

import (
	"archive/zip"
	"crypto/sha256"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type release struct {
	name  string
	files map[string]string
}

func main() {
	root, err := os.Getwd()
	must(err)
	dist := filepath.Join(root, "dist")
	must(os.RemoveAll(dist))
	must(os.MkdirAll(dist, 0o755))
	releases := []release{
		{"codecure-inside-job-windows-amd64", map[string]string{"codecure.exe": "build/codecure.exe", "start.bat": "start.bat", "README.md": "README.md", "THIRD_PARTY_NOTICES.md": "THIRD_PARTY_NOTICES.md"}},
		{"codecure-inside-job-linux-amd64", map[string]string{"codecure": "build/codecure-linux-amd64", "start.sh": "start.sh", "README.md": "README.md", "THIRD_PARTY_NOTICES.md": "THIRD_PARTY_NOTICES.md"}},
		{"codecure-inside-job-macos-unverified", map[string]string{"codecure-darwin-amd64": "build/codecure-darwin-amd64", "codecure-darwin-arm64": "build/codecure-darwin-arm64", "start.command": "start.command", "README.md": "README_MAC.md", "THIRD_PARTY_NOTICES.md": "THIRD_PARTY_NOTICES.md"}},
	}
	var sums []string
	for _, rel := range releases {
		dir := filepath.Join(dist, rel.name)
		must(os.MkdirAll(dir, 0o755))
		var names []string
		for n := range rel.files {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, name := range names {
			src := filepath.Join(root, rel.files[name])
			dst := filepath.Join(dir, name)
			copyFile(src, dst)
			if name == "codecure" || strings.HasPrefix(name, "codecure-darwin") || name == "start.sh" || name == "start.command" {
				must(os.Chmod(dst, 0o755))
			}
		}
		zipPath := filepath.Join(dist, rel.name+".zip")
		zipDir(dir, zipPath)
		b, err := os.ReadFile(zipPath)
		must(err)
		sum := sha256.Sum256(b)
		sums = append(sums, fmt.Sprintf("%x  %s", sum, filepath.Base(zipPath)))
	}
	must(os.WriteFile(filepath.Join(dist, "SHA256SUMS.txt"), []byte(strings.Join(sums, "\n")+"\n"), 0o644))
	verifyNoSource(dist)
}

func copyFile(src, dst string) {
	in, err := os.Open(src)
	must(err)
	defer in.Close()
	out, err := os.Create(dst)
	must(err)
	_, err = io.Copy(out, in)
	closeErr := out.Close()
	must(err)
	must(closeErr)
}
func zipDir(dir, outPath string) {
	out, err := os.Create(outPath)
	must(err)
	zw := zip.NewWriter(out)
	must(filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(filepath.Dir(dir), path)
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		h, err := zip.FileInfoHeader(info)
		if err != nil {
			return err
		}
		h.Name = filepath.ToSlash(rel)
		h.Method = zip.Deflate
		w, err := zw.CreateHeader(h)
		if err != nil {
			return err
		}
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		_, copyErr := io.Copy(w, f)
		closeErr := f.Close()
		if copyErr != nil {
			return copyErr
		}
		return closeErr
	}))
	must(zw.Close())
	must(out.Close())
}
func verifyNoSource(root string) {
	forbidden := []string{".go", ".c", "SOLUTION.md"}
	must(filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		for _, x := range forbidden {
			if strings.HasSuffix(path, x) {
				return fmt.Errorf("public release contains forbidden source: %s", path)
			}
		}
		return nil
	}))
}
func must(err error) {
	if err != nil {
		panic(err)
	}
}
