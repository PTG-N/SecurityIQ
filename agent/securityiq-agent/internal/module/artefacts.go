package module

import "errors"

// Artefact kinds a module may read through VerifiedArtefacts. The names are
// the proto ArtifactKind enum names (proto/securityiq/agent/v1/agent.proto).
// Agent binaries and software packages are not readable this way: the
// release wrapper and SoftwarePackages own those.
const (
	ArtefactRuleBundle     = "ARTIFACT_KIND_RULE_BUNDLE"
	ArtefactYaraSet        = "ARTIFACT_KIND_YARA_SET"
	ArtefactPatchCatalogue = "ARTIFACT_KIND_PATCH_CATALOGUE"
	ArtefactQueryCatalogue = "ARTIFACT_KIND_QUERY_CATALOGUE"
	ArtefactHashSet        = "ARTIFACT_KIND_HASH_SET"
	// ArtefactWebCategories: webfilter category lists (decision 14).
	ArtefactWebCategories = "ARTIFACT_KIND_WEB_CATEGORIES"
	// ArtefactIndicatorSet: threat-intelligence indicators for prevent,
	// webfilter and firewall (docs/agent/THREAT-INTEL.md 3.1).
	ArtefactIndicatorSet = "ARTIFACT_KIND_INDICATOR_SET"
	// ArtefactDetectionRules: Sigma-style behaviour rule set for the detect
	// module (docs/agent/DETECTION-CONTENT.md 3).
	ArtefactDetectionRules = "ARTIFACT_KIND_DETECTION_RULES"
)

// ReadableArtefactKinds lists every kind ReadVerifiedArtefact may be asked
// for. Any other kind is refused.
var ReadableArtefactKinds = []string{
	ArtefactRuleBundle, ArtefactYaraSet, ArtefactPatchCatalogue, ArtefactQueryCatalogue, ArtefactHashSet,
	ArtefactWebCategories, ArtefactIndicatorSet, ArtefactDetectionRules,
}

// ErrNoArtefact means no artefact of the kind has been installed yet. A
// module treats it as "use the built-in defaults". Every other error means
// an artefact exists but could not be verified: the module must refuse it
// (fail closed), never fall back to reading the file itself.
var ErrNoArtefact = errors.New("no artefact of this kind is installed")

// VerifiedArtefacts is an optional Runtime capability (type-asserted, like
// SoftwarePackages). It returns the bytes of the current pushed artefact of
// a kind (docs/agent/WIRE.md, GET artifacts) after the agent has verified
// them again, on this call, against the command-key signature stored at
// install time. Modules never receive the key and never need to know where
// the agent stores artefacts.
//
// version is the artefact version the control plane published. The call
// reads and verifies the file each time, so a module should cache the
// parsed result by version.
type VerifiedArtefacts interface {
	ReadVerifiedArtefact(kind string) (data []byte, version string, err error)
}
