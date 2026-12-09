package module

import (
	"context"
	"io"
)

// ArtefactUploads is an optional Runtime capability (type-asserted, like
// SoftwarePackages): it uploads a collected bundle to the control plane,
// bound to the COLLECT_ARTEFACT command that produced it (docs/agent/WIRE.md,
// "Artefact upload").
//
// r must yield exactly size bytes whose SHA-256 (lower-case hex) is sha256;
// the agent re-hashes while sending and fails if they differ. Uploads are
// resumable: calling again with the same command id continues from the last
// chunk the server acknowledged. The returned ref is the server's artefact id.
type ArtefactUploads interface {
	UploadArtefact(ctx context.Context, commandID string, r io.ReaderAt, size int64, sha256 string) (ref string, err error)
}
