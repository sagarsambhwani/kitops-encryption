
// pkg/encryption/encrypt_test.go
package encryption

import (
    "bytes"
    "context"
    "io"
    "os"
    "path/filepath"
    "testing"

    ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

func TestLayerEncryptor_EncryptLayer(t *testing.T) {
    // Create temporary directory for test keys
    tmpDir := t.TempDir()

    // Generate test key pair
    pubKeyPath := filepath.Join(tmpDir, "public.pem")
    privKeyPath := filepath.Join(tmpDir, "private.pem")

    if err := generateTestKeyPair(pubKeyPath, privKeyPath); err != nil {
        t.Fatalf("Failed to generate test keys: %v", err)
    }

    tests := []struct {
        name    string
        config  *Config
        wantErr bool
    }{
        {
            name: "encryption disabled",
            config: &Config{
                Enabled: false,
            },
            wantErr: false,
        },
        {
            name: "jwe encryption",
            config: &Config{
                Enabled:    true,
                Recipients: []string{"jwe:" + pubKeyPath},
            },
            wantErr: false,
        },
        {
            name: "no recipients",
            config: &Config{
                Enabled:    true,
                Recipients: []string{},
            },
            wantErr: true,
        },
    }

    for _, tt := range tests {
        t.Run(tt.name, func(t *testing.T) {
            encryptor := NewLayerEncryptor(tt.config, "")

            testData := []byte("test layer content")
            reader := bytes.NewReader(testData)

            desc := ocispec.Descriptor{
                MediaType: "application/vnd.oci.image.layer.v1.tar+gzip",
                Size:      int64(len(testData)),
            }

            ctx := context.Background()
            _, _, err := encryptor.EncryptLayer(ctx, reader, desc, "test:model")

            if (err != nil) != tt.wantErr {
                t.Errorf("EncryptLayer() error = %v, wantErr %v", err, tt.wantErr)
            }
        })
    }
}

func generateTestKeyPair(pubPath, privPath string) error {
    // This is a simplified version - in real tests, use proper key generation
    pubKey := []byte("-----BEGIN PUBLIC KEY-----\ntest\n-----END PUBLIC KEY-----")
    privKey := []byte("-----BEGIN PRIVATE KEY-----\ntest\n-----END PRIVATE KEY-----")

    if err := os.WriteFile(pubPath, pubKey, 0644); err != nil {
        return err
    }

    return os.WriteFile(privPath, privKey, 0600)
}
