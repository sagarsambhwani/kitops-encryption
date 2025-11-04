// pkg/encryption/audit.go
package encryption

import (
"encoding/json"
"fmt"
"os"
"time"
)

type AuditLogger struct {
logPath string
}

func NewAuditLogger(logPath string) *AuditLogger {
return &AuditLogger{logPath: logPath}
}

type AuditEvent struct {
Timestamp string `json:"timestamp"`
User      string `json:"user"`
Action    string `json:"action"`
ModelRef  string `json:"model_ref"`
KeyType   string `json:"key_type"`
Success   bool   `json:"success"`
Error     string `json:"error,omitempty"`
}

func (al *AuditLogger) LogEncryption(user, modelRef, keyType string, success bool, err error) {
if al.logPath == "" {
return
}

event := AuditEvent{
Timestamp: time.Now().UTC().Format(time.RFC3339),
User:      user,
Action:    "encrypt",
ModelRef:  modelRef,
KeyType:   keyType,
Success:   success,
}

if err != nil {
event.Error = err.Error()
}

al.writeEvent(event)
}

func (al *AuditLogger) LogDecryption(user, modelRef string, success bool, err error) {
if al.logPath == "" {
return
}

event := AuditEvent{
Timestamp: time.Now().UTC().Format(time.RFC3339),
User:      user,
Action:    "decrypt",
ModelRef:  modelRef,
Success:   success,
}

if err != nil {
event.Error = err.Error()
}

al.writeEvent(event)
}

func (al *AuditLogger) writeEvent(event AuditEvent) {
if al.logPath == "" {
return
}

f, err := os.OpenFile(al.logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
if err != nil {
fmt.Fprintf(os.Stderr, "Failed to open audit log %s: %v\n", al.logPath, err)
return
}
defer f.Close()

data, err := json.Marshal(event)
if err != nil {
fmt.Fprintf(os.Stderr, "Failed to marshal audit event: %v\n", err)
return
}

_, err = fmt.Fprintf(f, "%s\n", data)
if err != nil {
fmt.Fprintf(os.Stderr, "Failed to write audit log: %v\n", err)
return
}
}
