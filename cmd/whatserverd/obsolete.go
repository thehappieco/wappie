package main

import (
	"log/slog"

	"whatserver2/internal/config"
)

// logObsoleteSettings says once at start which accepted settings no longer do
// anything, so an operator can drop them from the environment file. It never
// stops the server: the files that still carry them must keep starting.
func logObsoleteSettings(cfg config.Config, log *slog.Logger) {
	if old := cfg.WADeviceNameObsolete; old != "" {
		log.Warn("WS_WA_DEVICE_NAME is obsolete and can be removed; new WhatsApp links are named "+
			config.WALinkedDeviceName+" and existing links keep their name until linked again",
			"value", old)
	}
}
