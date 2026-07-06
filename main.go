package main

import (
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"

	"github.com/linn221/analyse_raw_http/filter"
	"github.com/linn221/analyse_raw_http/generator"
	"github.com/linn221/analyse_raw_http/parser"
	"github.com/linn221/analyse_raw_http/processor"
)

func main() {
	wd, err := os.Getwd()
	if err != nil {
		log.Fatal(err)
	}

	rawDir := filepath.Join(wd, "raw")
	templatePath := filepath.Join(wd, "ui", "index.html")
	sitemapTemplatePath := filepath.Join(wd, "ui", "sitemap.html")
	outputPath := filepath.Join(wd, "index.html")
	sitemapOutputPath := filepath.Join(wd, "sitemap.html")

	visits, err := parser.ParseDirectory(rawDir)
	if err != nil {
		log.Fatalf("parse raw files: %v", err)
	}

	hostPatterns := os.Args[1:]
	total := len(visits)
	if len(hostPatterns) > 0 {
		visits = filter.VisitsByHost(visits, hostPatterns)
	}

	result := processor.Process(visits, rawDir)

	if err := generator.GenerateHTML(result, rawDir, templatePath, outputPath); err != nil {
		log.Fatalf("generate index.html: %v", err)
	}

	if err := generator.GenerateSitemapHTML(result, sitemapTemplatePath, sitemapOutputPath); err != nil {
		log.Fatalf("generate sitemap.html: %v", err)
	}

	if len(hostPatterns) > 0 {
		fmt.Printf("Processed %d visits (%d after host filter %v) -> %s\n", total, len(visits), hostPatterns, outputPath)
	} else {
		fmt.Printf("Processed %d visits -> %s\n", len(visits), outputPath)
	}

	if err := openInBrowser(outputPath); err != nil {
		log.Printf("open browser: %v", err)
	}
}

func openInBrowser(path string) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}

	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "linux":
		cmd = exec.Command("xdg-open", abs)
	case "darwin":
		cmd = exec.Command("open", abs)
	case "windows":
		cmd = exec.Command("cmd", "/c", "start", "", abs)
	default:
		return fmt.Errorf("unsupported platform: %s", runtime.GOOS)
	}
	return cmd.Start()
}
