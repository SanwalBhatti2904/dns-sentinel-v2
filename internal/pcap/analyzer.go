package pcap

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// DefaultWorkerPath is where the Rust worker is expected relative to the
// project root: bin/dns-pcap-worker, or bin/dns-pcap-worker.exe on Windows.
func DefaultWorkerPath() string {
	if runtime.GOOS == "windows" {
		return filepath.Join("bin", "dns-pcap-worker.exe")
	}
	return filepath.Join("bin", "dns-pcap-worker")
}

// PcapEvent mirrors one JSON line emitted by the Rust dns-pcap-worker.
type PcapEvent struct {
	Event       string  `json:"event"`
	File        *string `json:"file,omitempty"`
	TimestampUs *uint64 `json:"timestamp_us,omitempty"`
	SrcIP       *string `json:"src_ip,omitempty"`
	DstIP       *string `json:"dst_ip,omitempty"`
	SrcPort     *uint16 `json:"src_port,omitempty"`
	DstPort     *uint16 `json:"dst_port,omitempty"`
	Transport   *string `json:"transport,omitempty"`
	DnsID       *uint16 `json:"dns_id,omitempty"`
	IsResponse  *bool   `json:"is_response,omitempty"`
	Opcode      *uint8  `json:"opcode,omitempty"`
	Rcode       *string `json:"rcode,omitempty"`
	Truncated   *bool   `json:"truncated,omitempty"`
	QuestionCnt *uint16 `json:"question_count,omitempty"`
	AnswerCnt   *uint16 `json:"answer_count,omitempty"`
	AuthorityCn *uint16 `json:"authority_count,omitempty"`
	AdditionalC *uint16 `json:"additional_count,omitempty"`
	Qname       *string `json:"qname,omitempty"`
	Qtype       *string `json:"qtype,omitempty"`
	Qclass      *string `json:"qclass,omitempty"`
	PacketLen   *int    `json:"packet_len,omitempty"`
	Error       *string `json:"error,omitempty"`
	PacketsSeen *uint64 `json:"packets_seen,omitempty"`
	DnsMessages *uint64 `json:"dns_messages,omitempty"`
	ParseErrors *uint64 `json:"parse_errors,omitempty"`
}

type PcapSummary struct {
	File        string
	PacketsSeen uint64
	DnsMessages uint64
	ParseErrors uint64
	Events      []PcapEvent
	FatalError  *string
}

const (
	// WorkerTimeout bounds one worker run so a hostile file cannot pin a CPU forever.
	WorkerTimeout = 120 * time.Second
	// MaxStoredEvents bounds how many events are persisted for browsing/export.
	MaxStoredEvents = 200000
)

func resolveWorker(workerPath string) (string, error) {
	absWorker, err := filepath.Abs(workerPath)
	if err != nil {
		return "", fmt.Errorf("failed to resolve worker path: %w", err)
	}
	// On Windows the file carries an .exe suffix even when the path was given without it.
	if runtime.GOOS == "windows" && !strings.EqualFold(filepath.Ext(absWorker), ".exe") {
		if _, err := os.Stat(absWorker); err != nil {
			absWorker += ".exe"
		}
	}
	if st, err := os.Stat(absWorker); err != nil || st.IsDir() {
		return "", fmt.Errorf("Rust worker not found at %s. Build it first (make build-rust, or scripts/windows/install.bat on Windows)", absWorker)
	}
	return absWorker, nil
}

// WorkerAvailable reports whether the worker binary exists.
func WorkerAvailable(workerPath string) bool {
	_, err := resolveWorker(workerPath)
	return err == nil
}

// stream runs the worker and calls handle for every JSON line it emits.
func stream(pcapPath, workerPath string, handle func(ev *PcapEvent, raw []byte) error) (*PcapSummary, error) {
	absWorker, err := resolveWorker(workerPath)
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithTimeout(context.Background(), WorkerTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, absWorker, pcapPath)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("failed to create stdout pipe: %w", err)
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("failed to start Rust worker: %w", err)
	}

	summary := &PcapSummary{}
	reader := bufio.NewReaderSize(stdout, 256*1024)
	var handleErr error

	for {
		line, err := readLine(reader, 1<<20)
		if len(line) > 0 {
			var event PcapEvent
			if json.Unmarshal(line, &event) == nil { // malformed lines are ignored
				switch event.Event {
				case "fatal_error":
					if event.Error != nil {
						summary.FatalError = event.Error
					}
				case "summary":
					if event.File != nil {
						summary.File = *event.File
					}
					if event.PacketsSeen != nil {
						summary.PacketsSeen = *event.PacketsSeen
					}
					if event.DnsMessages != nil {
						summary.DnsMessages = *event.DnsMessages
					}
					if event.ParseErrors != nil {
						summary.ParseErrors = *event.ParseErrors
					}
				default:
					if handleErr == nil {
						handleErr = handle(&event, line)
					}
				}
			}
		}
		if err != nil {
			if err != io.EOF {
				cmd.Process.Kill()
				cmd.Wait()
				return nil, fmt.Errorf("error reading worker output: %w", err)
			}
			break
		}
	}

	waitErr := cmd.Wait() // always reap the child
	if ctx.Err() == context.DeadlineExceeded {
		return nil, fmt.Errorf("PCAP analysis timed out after %s", WorkerTimeout)
	}
	if handleErr != nil {
		return nil, handleErr
	}
	if summary.FatalError != nil {
		return summary, fmt.Errorf("PCAP analysis failed: %s", *summary.FatalError)
	}
	if waitErr != nil {
		return nil, fmt.Errorf("Rust worker exited with error: %w", waitErr)
	}
	return summary, nil
}

// readLine reads one line, discarding anything beyond max bytes.
func readLine(r *bufio.Reader, max int) ([]byte, error) {
	var out []byte
	for {
		chunk, isPrefix, err := r.ReadLine()
		if len(out)+len(chunk) <= max {
			out = append(out, chunk...)
		}
		if err != nil {
			return out, err
		}
		if !isPrefix {
			return out, nil
		}
	}
}

// Analyze keeps the original in-memory behaviour used by the CLI: events are
// only collected when verbose is set.
func Analyze(pcapPath string, workerPath string, verbose bool) (*PcapSummary, error) {
	var events []PcapEvent
	summary, err := stream(pcapPath, workerPath, func(ev *PcapEvent, _ []byte) error {
		if verbose && len(events) < MaxStoredEvents {
			events = append(events, *ev)
		}
		return nil
	})
	if summary != nil {
		summary.Events = events
	}
	return summary, err
}

type StoredResult struct {
	Summary       *PcapSummary
	StoredEvents  int
	EventsTrimmed bool
}

// AnalyzeToFile streams worker events into a JSON Lines file instead of
// holding them in memory, so even a 50 MB capture needs only a small buffer.
func AnalyzeToFile(pcapPath, workerPath, outPath string) (*StoredResult, error) {
	out, err := os.OpenFile(outPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return nil, fmt.Errorf("failed to create result file: %w", err)
	}
	w := bufio.NewWriterSize(out, 128*1024)
	res := &StoredResult{}

	summary, err := stream(pcapPath, workerPath, func(_ *PcapEvent, raw []byte) error {
		if res.StoredEvents >= MaxStoredEvents {
			res.EventsTrimmed = true
			return nil
		}
		if _, err := w.Write(raw); err != nil {
			return err
		}
		if err := w.WriteByte('\n'); err != nil {
			return err
		}
		res.StoredEvents++
		return nil
	})
	ferr := w.Flush()
	cerr := out.Close()
	if err == nil && ferr != nil {
		err = ferr
	}
	if err == nil && cerr != nil {
		err = cerr
	}
	res.Summary = summary
	if err != nil {
		os.Remove(outPath)
		if errors.Is(err, os.ErrPermission) {
			err = fmt.Errorf("failed to write result file")
		}
		return res, err
	}
	return res, nil
}
