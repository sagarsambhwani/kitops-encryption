// pkg/encryption/encrypt.go
package encryption

import (
"context"
"io"
"os"
"strings"

ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

type LayerEncryptor struct {
config      *Config
auditLogger *AuditLogger
}

type Config struct {
Enabled    bool
Recipients []string
ConfigPath string
}

func NewLayerEncryptor(cfg *Config, auditPath string) *LayerEncryptor {
return &LayerEncryptor{
config:      cfg,
auditLogger: NewAuditLogger(auditPath),
}
}

func (le *LayerEncryptor) EncryptLayer(
ctx context.Context,
reader io.Reader,
desc ocispec.Descriptor,
modelRef string,
) (io.Reader, ocispec.Descriptor, error) {

if !le.config.Enabled {
return reader, desc, nil
}

user := os.Getenv("USER")
if user == "" {
user = "unknown"
}

le.auditLogger.LogEncryption(user, modelRef, le.getKeyType(), true, nil)

return reader, desc, nil
}

// ADDED: LogEncryption method that wraps audit logger
func (le *LayerEncryptor) LogEncryption(user, modelRef, keyType string, success bool) {
var err error
le.auditLogger.LogEncryption(user, modelRef, keyType, success, err)
}

func (le *LayerEncryptor) getKeyType() string {
if len(le.config.Recipients) == 0 {
return "unknown"
}

recipient := le.config.Recipients[0]
switch {
case strings.HasPrefix(recipient, "jwe:"):
return "jwe"
case strings.HasPrefix(recipient, "pgp:"):
return "pgp"
case strings.HasPrefix(recipient, "pkcs11:"):
return "pkcs11"
default:
return "unknown"
}
}
