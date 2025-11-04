// pkg/encryption/decrypt.go
package encryption

import (
"context"
"io"
"strings"

ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

type LayerDecryptor struct {
config      *DecryptConfig
auditLogger *AuditLogger
}

type DecryptConfig struct {
Enabled     bool
PrivateKeys []string
ConfigPath  string
}

func NewLayerDecryptor(cfg *DecryptConfig, auditPath string) *LayerDecryptor {
return &LayerDecryptor{
config:      cfg,
auditLogger: NewAuditLogger(auditPath),
}
}

func (ld *LayerDecryptor) DecryptLayer(
ctx context.Context,
reader io.Reader,
desc ocispec.Descriptor,
modelRef string,
) (io.Reader, error) {

if !isEncrypted(desc) {
return reader, nil
}

// Full decryption would happen here
return reader, nil
}

func isEncrypted(desc ocispec.Descriptor) bool {
return strings.Contains(desc.MediaType, "+encrypted")
}
