package module

import "context"

// SoftwareManifest is the signed catalogue entry of a software package
// (decision 4). There is no command line, argument, URL or script field: the
// format alone decides how a package installs.
type SoftwareManifest struct {
	ID       string `json:"id"`
	Platform string `json:"platform"`
	Arch     string `json:"arch,omitempty"`
	Format   string `json:"format"` // msi | msix | pkg | deb | rpm (closed set)
	SHA256   string `json:"sha256"`
	Size     int64  `json:"size"`
	Product  struct {
		Name      string `json:"name"`
		Version   string `json:"version,omitempty"`
		Publisher string `json:"publisher,omitempty"`
	} `json:"product"`
	Uninstall struct {
		MsiProductCode string `json:"msi_product_code,omitempty"`
	} `json:"uninstall"`
}

// SoftwarePackage is a package whose signed manifest and file hash the agent
// has verified with the command key.
type SoftwarePackage struct {
	Manifest SoftwareManifest
	// Path is the verified package file in agent-private storage (0600).
	Path string
}

// SoftwarePackages is an optional Runtime capability: the software module
// type-asserts the Runtime to it. The real runtime implements it; it fails
// closed when the agent has no control-plane connection.
type SoftwarePackages interface {
	FetchSoftwarePackage(ctx context.Context, softwareID string) (SoftwarePackage, error)
}
