package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/Binject/debug/pe"
	api "github.com/carved4/go-wincall"
)
type HexAddress32 uint32
type HexAddress uint64
type ExportInfo struct {
	Name               string       `json:"name"`
	Hash               uint32       `json:"hash"`
	Address            HexAddress   `json:"address"`
	VirtualAddress     HexAddress32 `json:"va"`
	Ordinal            uint32       `json:"ordinal"`
	Forward            string       `json:"forward,omitempty"`
}
type DLLExportData struct {
	DLLName     string       `json:"dll_name"`
	ModuleBase  HexAddress   `json:"module_base"`
	Timestamp   string       `json:"timestamp"`
	ExportCount int          `json:"export_count"`
	Exports     []ExportInfo `json:"exports"`
}
type exportWork struct {
	index    int
	export   pe.Export
	moduleBase uintptr
}
type exportResult struct {
	index int
	info  ExportInfo
}
func (h HexAddress) MarshalJSON() ([]byte, error) {
	buf := make([]byte, 0, 20)
	buf = append(buf, '"', '0', 'x')
	buf = appendHex64(buf, uint64(h))
	buf = append(buf, '"')
	return buf, nil
}

func (h HexAddress32) MarshalJSON() ([]byte, error) {
	buf := make([]byte, 0, 12)
	buf = append(buf, '"', '0', 'x')
	buf = appendHex32(buf, uint32(h))
	buf = append(buf, '"')
	return buf, nil
}
func appendHex64(buf []byte, val uint64) []byte {
	const hexChars = "0123456789ABCDEF"
	for i := 60; i >= 0; i -= 4 {
		buf = append(buf, hexChars[(val>>i)&0xF])
	}
	return buf
}
func appendHex32(buf []byte, val uint32) []byte {
	const hexChars = "0123456789ABCDEF"
	for i := 28; i >= 0; i -= 4 {
		buf = append(buf, hexChars[(val>>i)&0xF])
	}
	return buf
}

func processExportsConcurrently(peExports []pe.Export, moduleBase uintptr) []ExportInfo {
	numWorkers := runtime.NumCPU()
	if numWorkers > len(peExports) {
		numWorkers = len(peExports)
	}
	
	workBufSize := min(len(peExports), numWorkers*2)
	resultBufSize := min(len(peExports), numWorkers*4)
	
	workChan := make(chan exportWork, workBufSize)
	resultChan := make(chan exportResult, resultBufSize)
	
	var wg sync.WaitGroup
	for i := 0; i < numWorkers; i++ {
		wg.Add(1)
		go exportWorker(&wg, workChan, resultChan)
	}
	
	go func() {
		for i, export := range peExports {
			workChan <- exportWork{
				index:      i,
				export:     export,
				moduleBase: moduleBase,
			}
		}
		close(workChan)
	}()
	
	go func() {
		wg.Wait()
		close(resultChan)
	}()
	
	exports := make([]ExportInfo, len(peExports))
	
	for result := range resultChan {
		exports[result.index] = result.info
	}
	
	return exports
}

func exportWorker(wg *sync.WaitGroup, workChan <-chan exportWork, resultChan chan<- exportResult) {
	defer wg.Done()
	
	for work := range workChan {
		functionHash := api.GetHash(work.export.Name)
		rva := work.export.VirtualAddress
		absoluteAddr := work.moduleBase + uintptr(rva)
		result := exportResult{
			index: work.index,
			info: ExportInfo{
				Name:            work.export.Name,
				Hash:            functionHash,
				Address:         HexAddress(absoluteAddr),
				VirtualAddress:  HexAddress32(rva),
				Ordinal:         work.export.Ordinal,
				Forward:         work.export.Forward,
			},
		}
		
		resultChan <- result
	}
}

func main() {
	fmt.Printf(`                                                     __                  __                                   
                                                    /  |                /  |                                  
  ______   __    __   ______    ______    ______   _$$ |_           ____$$ | __    __  _____  ____    ______  
 /      \ /  \  /  | /      \  /      \  /      \ / $$   |         /    $$ |/  |  /  |/     \/    \  /      \ 
/$$$$$$  |$$  \/$$/ /$$$$$$  |/$$$$$$  |/$$$$$$  |$$$$$$/         /$$$$$$$ |$$ |  $$ |$$$$$$ $$$$  |/$$$$$$  |
$$    $$ | $$  $$<  $$ |  $$ |$$ |  $$ |$$ |  $$/   $$ | __       $$ |  $$ |$$ |  $$ |$$ | $$ | $$ |$$ |  $$ |
$$$$$$$$/  /$$$$  \ $$ |__$$ |$$ \__$$ |$$ |        $$ |/  |      $$ \__$$ |$$ \__$$ |$$ | $$ | $$ |$$ |__$$ |
$$       |/$$/ $$  |$$    $$/ $$    $$/ $$ |        $$  $$/       $$    $$ |$$    $$/ $$ | $$ | $$ |$$    $$/ 
 $$$$$$$/ $$/   $$/ $$$$$$$/   $$$$$$/  $$/          $$$$/         $$$$$$$/  $$$$$$/  $$/  $$/  $$/ $$$$$$$/  
                    $$ |                                                                            $$ |      
                    $$ |                                                                            $$ |      
                    $$/                                                                             $$/       `)
	if len(os.Args) < 2 {
		fmt.Println("\n[+] usage: exports.exe <dll_name>")
		fmt.Println("example: exports.exe kernel32.dll")
		os.Exit(1)
	}

	dllName := os.Args[1]

	moduleBase := api.LoadLibraryW(dllName)
	if moduleBase == 0 {
		fmt.Printf("Error: Failed to load DLL '%s'. Please check:\n", dllName)
		fmt.Println("  - DLL exists in system PATH or current directory")
		fmt.Println("  - DLL is valid and not corrupted")
		fmt.Println("  - DLL architecture matches this program (x64)")
		fmt.Println("  - All DLL dependencies are available")
		os.Exit(1)
	}
	
	peExports := getDLLExports(moduleBase)
	if len(peExports) == 0 {
		fmt.Println("No exports found or failed to parse exports")
		return
	}

	exports := processExportsConcurrently(peExports, moduleBase)

	dllData := DLLExportData{
		DLLName:     dllName,
		ModuleBase:  HexAddress(moduleBase),
		Timestamp:   time.Now().Format(time.RFC3339),
		ExportCount: len(peExports),
		Exports:     exports,
	}

	saveToJSON(dllData, dllName)
}

func saveToJSON(data DLLExportData, dllName string) {
	baseName := strings.TrimSuffix(filepath.Base(dllName), filepath.Ext(dllName))
	filename := baseName + "_exports.json"
	
	file, err := os.Create(filename)
	if err != nil {
		fmt.Printf("Error creating JSON file: %v\n", err)
		return
	}
	defer file.Close()
	
	writer := bufio.NewWriterSize(file, 64*1024)
	defer writer.Flush()
	
	encoder := json.NewEncoder(writer)
	encoder.SetIndent("", "  ")
	
	if err := encoder.Encode(data); err != nil {
		fmt.Printf("Error marshaling to JSON: %v\n", err)
		return
	}
}

func getDLLExports(moduleBase uintptr) []pe.Export {
	reader := &memoryReader{baseAddr: moduleBase}
	
	peFile, err := pe.NewFileFromMemory(reader)
	if err != nil {
		fmt.Printf("Failed to parse PE file: %v\n", err)
		return nil
	}
	defer peFile.Close()

	exports, err := peFile.Exports()
	if err != nil {
		fmt.Printf("Failed to get exports: %v\n", err)
		return nil
	}

	return exports
}

type memoryReader struct {
	baseAddr uintptr
}

func (m *memoryReader) ReadAt(p []byte, off int64) (n int, err error) {
	if off < 0 {
		return 0, io.EOF
	}
	if len(p) == 0 {
		return 0, nil
	}
	
	addr := m.baseAddr + uintptr(off)
	
	src := unsafe.Slice((*byte)(unsafe.Pointer(addr)), len(p))
	copy(p, src)
	
	return len(p), nil
}

