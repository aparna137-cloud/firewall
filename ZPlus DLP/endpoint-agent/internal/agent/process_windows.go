package agent

import (
	"context"
	"fmt"
	"os"
	"time"
	"unsafe"

	"github.com/ayushlegend-123/zplus-dlp-agent/internal/backend"
	"golang.org/x/sys/windows"
)

type processInfo struct {
	Name       string
	PID        uint32
	ParentPID  uint32
	Executable string
}

// RunProcessMonitor establishes a baseline and reports newly
// observed processes every five seconds.
func RunProcessMonitor(
	ctx context.Context,
	client *backend.Client,
	log interface {
		Info(string, ...any)
		Error(string, ...any)
	},
) {
	previous, err := getProcessSnapshot()
	if err != nil {
		log.Error("Initial process snapshot failed", "error", err)
		return
	}

	log.Info("Process monitoring started",
		"initial_process_count", len(previous),
		"scan_interval_seconds", 5,
	)

	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			log.Info("Process monitoring stopped")
			return

		case <-ticker.C:
			current, err := getProcessSnapshot()
			if err != nil {
				log.Error("Process snapshot failed", "error", err)
				continue
			}

			// Keep successfully observed processes and retry failed transmissions.
			nextPrevious := make(map[uint32]processInfo, len(current))

			for pid, process := range current {
				oldProcess, exists := previous[pid]

				// Skip a process only when its metadata is unchanged.
				if exists && oldProcess == process {
					nextPrevious[pid] = process
					continue
				}

				event := backend.ProcessEvent{
					Username:        currentUsername(),
					ProcessName:     process.Name,
					ProcessID:       process.PID,
					ParentProcessID: process.ParentPID,
					ExecutablePath:  process.Executable,
					OccurredAt:      time.Now().UTC(),
				}

				if err := client.SendProcessEvent(ctx, event); err != nil {
					log.Error("Process event transmission failed",
						"process_name", process.Name,
						"process_id", process.PID,
						"error", err,
					)
					continue
				}

				nextPrevious[pid] = process

				log.Info("Process event sent",
					"process_name", process.Name,
					"process_id", process.PID,
					"parent_process_id", process.ParentPID,
					"executable_path", process.Executable,
				)
			}

			previous = nextPrevious
		}
	}
}

// getProcessSnapshot uses the Windows Tool Help API to enumerate processes.
func getProcessSnapshot() (map[uint32]processInfo, error) {
	snapshot, err := windows.CreateToolhelp32Snapshot(
		windows.TH32CS_SNAPPROCESS,
		0,
	)
	if err != nil {
		return nil, fmt.Errorf("create process snapshot: %w", err)
	}
	defer windows.CloseHandle(snapshot)

	processes := make(map[uint32]processInfo)

	entry := windows.ProcessEntry32{
		Size: uint32(unsafe.Sizeof(windows.ProcessEntry32{})),
	}

	err = windows.Process32First(snapshot, &entry)
	if err != nil {
		if err == windows.ERROR_NO_MORE_FILES {
			return processes, nil
		}
		return nil, fmt.Errorf("read first process entry: %w", err)
	}

	for {
		pid := entry.ProcessID

		if pid != 0 {
			processes[pid] = processInfo{
				Name:       windows.UTF16ToString(entry.ExeFile[:]),
				PID:        pid,
				ParentPID:  entry.ParentProcessID,
				Executable: getExecutablePath(pid),
			}
		}

		err = windows.Process32Next(snapshot, &entry)
		if err != nil {
			if err == windows.ERROR_NO_MORE_FILES {
				break
			}
			return nil, fmt.Errorf("read next process entry: %w", err)
		}
	}

	return processes, nil
}

// getExecutablePath returns an empty string when Windows denies access.
func getExecutablePath(pid uint32) string {
	handle, err := windows.OpenProcess(
		windows.PROCESS_QUERY_LIMITED_INFORMATION,
		false,
		pid,
	)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(handle)

	buffer := make([]uint16, 32768)
	size := uint32(len(buffer))

	err = windows.QueryFullProcessImageName(
		handle,
		0,
		&buffer[0],
		&size,
	)
	if err != nil {
		return ""
	}

	return windows.UTF16ToString(buffer[:size])
}

func currentUsername() string {
	username := os.Getenv("USERNAME")
	if username == "" {
		return "unknown"
	}
	return username
}
