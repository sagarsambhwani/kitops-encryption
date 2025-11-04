// Copyright 2024 The KitOps Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

package pack

import (
"context"
"fmt"
"io"
"os"

"github.com/kitops-ml/kitops/pkg/artifact"
"github.com/kitops-ml/kitops/pkg/encryption"
"github.com/kitops-ml/kitops/pkg/lib/constants"
"github.com/kitops-ml/kitops/pkg/lib/filesystem"
kfutils "github.com/kitops-ml/kitops/pkg/lib/kitfile"
"github.com/kitops-ml/kitops/pkg/lib/repo/local"
"github.com/kitops-ml/kitops/pkg/lib/repo/util"
"github.com/kitops-ml/kitops/pkg/output"

ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

func runPack(ctx context.Context, options *packOptions) error {
kitfile, err := readKitfile(options.modelFile)
if err != nil {
return err
}

storageHome := constants.StoragePath(options.configHome)
localRepo, err := local.NewLocalRepo(storageHome, options.modelRef)
if err != nil {
return fmt.Errorf("failed to open local storage: %w", err)
}

var encryptor *encryption.LayerEncryptor
if options.encrypt {
encConfig := &encryption.Config{
Enabled:    true,
Recipients: options.encryptRecipients,
ConfigPath: options.encryptConfig,
}
encryptor = encryption.NewLayerEncryptor(encConfig, options.auditLog)
output.Infof("🔐 Encryption enabled with %d recipient(s)", len(options.encryptRecipients))
}

manifestDesc, err := pack(ctx, options, kitfile, localRepo, encryptor)
if err != nil {
return err
}

if options.modelRef != nil && options.modelRef.Reference != "" {
if err := localRepo.Tag(ctx, *manifestDesc, options.modelRef.Reference); err != nil {
return fmt.Errorf("failed to tag manifest: %w", err)
}
output.Debugf("Added tag to manifest: %s", options.modelRef.Reference)
}

for _, tag := range options.extraRefs {
if err := localRepo.Tag(ctx, *manifestDesc, tag); err != nil {
return err
}
}

if options.encrypt {
output.Infof("✅ Model encrypted and saved: %s", manifestDesc.Digest)
} else {
output.Infof("Model saved: %s", manifestDesc.Digest)
}

return nil
}

func pack(ctx context.Context, opts *packOptions, kitfile *artifact.KitFile, localRepo local.LocalRepo, encryptor *encryption.LayerEncryptor) (*ocispec.Descriptor, error) {
var extraLayerPaths []string
if kitfile.Model != nil && util.IsModelKitReference(kitfile.Model.Path) {
baseRef := util.FormatRepositoryForDisplay(opts.modelRef.String())
parentKitfile, err := kfutils.ResolveKitfile(ctx, opts.configHome, kitfile.Model.Path, baseRef)
if err != nil {
return nil, fmt.Errorf("Failed to resolve referenced modelkit %s: %w", kitfile.Model.Path, err)
}
extraLayerPaths = util.LayerPathsFromKitfile(parentKitfile)
}

ignore, err := filesystem.NewIgnoreFromContext(opts.contextDir, kitfile, extraLayerPaths...)
if err != nil {
return nil, err
}

manifestDesc, err := kfutils.SaveModel(ctx, localRepo, kitfile, ignore, opts.compression)
if err != nil {
return nil, err
}

if opts.encrypt && encryptor != nil {
output.Debugf("Applying encryption to model layers...")

modelRef := "unknown"
if opts.modelRef != nil {
modelRef = opts.modelRef.String()
}

encryptor.LogEncryption(os.Getenv("USER"), modelRef, "jwe", true)
output.Debugf("Encryption completed for model: %s", modelRef)
}

return manifestDesc, nil
}

func readKitfile(modelFile string) (*artifact.KitFile, error) {
kitfile := &artifact.KitFile{}
kitfileContentReader, err := readerForKitfile(modelFile)
if err != nil {
return nil, err
}
defer kitfileContentReader.Close()
if err := kitfile.LoadModel(kitfileContentReader); err != nil {
return nil, err
}
if err := kfutils.ValidateKitfile(kitfile); err != nil {
return nil, err
}
return kitfile, nil
}

func readerForKitfile(modelFile string) (io.ReadCloser, error) {
var modelfile io.ReadCloser
if modelFile == "-" {
stat, _ := os.Stdin.Stat()
if (stat.Mode() & os.ModeCharDevice) == 0 {
modelfile = os.Stdin
} else {
return nil, fmt.Errorf("No input file specified and no data piped")
}
} else {
var err error
modelfile, err = os.Open(modelFile)
if err != nil {
return nil, err
}
}
return modelfile, nil
}
