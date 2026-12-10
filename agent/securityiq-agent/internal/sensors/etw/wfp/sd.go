package wfp

// Security descriptors for FWPM_CONDITION_ALE_USER_ID, built in pure Go so
// their bytes are unit-tested on every runner (no advapi32 call needed).
//
// WFP evaluates an ALE_USER_ID condition (FWP_MATCH_EQUAL with an
// FWP_SECURITY_DESCRIPTOR_TYPE value) as an access check: the condition
// matches when the security descriptor grants FWP_ACTRL_MATCH_FILTER to the
// token of the process that owns the socket. MatchSecurityDescriptor builds
// the self-relative descriptor of the SDDL
//
//	O:SYG:SYD:(A;;CC;;;<sid 1>)(A;;CC;;;<sid 2>)...
//
// (CC is the SDDL name of access bit 0x1, which is FWP_ACTRL_MATCH_FILTER).

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// CondALEUserID is FWPM_CONDITION_ALE_USER_ID: the user (token) of the
// process that owns the socket, matched through a security descriptor.
var CondALEUserID = MustGUID("{AF043A0A-B34D-4F86-979C-C90371AF6E66}")

// DataSecurityDescriptor is FWP_SECURITY_DESCRIPTOR_TYPE: the value is a
// pointer to an FWP_BYTE_BLOB holding a self-relative security descriptor.
const DataSecurityDescriptor uint32 = 14

// ActrlMatchFilter is FWP_ACTRL_MATCH_FILTER, the right an ALE_USER_ID
// security descriptor must grant for the condition to match.
const ActrlMatchFilter uint32 = 0x1

// Well-known SIDs used in isolation filters.
const (
	SIDLocalSystem    = "S-1-5-18" // NT AUTHORITY\SYSTEM (the agent service)
	SIDLocalService   = "S-1-5-19" // NT AUTHORITY\LOCAL SERVICE (DHCP client)
	SIDNetworkService = "S-1-5-20" // NT AUTHORITY\NETWORK SERVICE (DNS client, Dnscache)
)

// maxSDSIDs bounds a descriptor (each SID becomes one ACE).
const maxSDSIDs = 16

// SIDBytes encodes a string SID ("S-1-5-18") in its binary form.
func SIDBytes(s string) ([]byte, error) {
	p := strings.Split(strings.ToUpper(strings.TrimSpace(s)), "-")
	if len(p) < 3 || p[0] != "S" || p[1] != "1" {
		return nil, fmt.Errorf("bad SID %q", s)
	}
	auth, err := strconv.ParseUint(p[2], 10, 48)
	if err != nil {
		return nil, fmt.Errorf("bad SID authority in %q", s)
	}
	subs := p[3:]
	if len(subs) > 15 {
		return nil, fmt.Errorf("SID %q has too many sub-authorities", s)
	}
	b := make([]byte, 8+4*len(subs))
	b[0], b[1] = 1, byte(len(subs))
	for i := 0; i < 6; i++ {
		b[2+i] = byte(auth >> (8 * (5 - i)))
	}
	for i, sub := range subs {
		v, err := strconv.ParseUint(sub, 10, 32)
		if err != nil {
			return nil, fmt.Errorf("bad SID sub-authority in %q", s)
		}
		binary.LittleEndian.PutUint32(b[8+4*i:], uint32(v))
	}
	return b, nil
}

// MatchSecurityDescriptor returns the self-relative security descriptor
// O:SY G:SY D:(A;;CC;;;sid)... that grants FWP_ACTRL_MATCH_FILTER to each
// of sids and to nobody else. It refuses an empty list: a descriptor that
// grants nobody would make a permit dead, and an empty DACL is a mistake
// worth surfacing.
func MatchSecurityDescriptor(sids []string) ([]byte, error) {
	if len(sids) == 0 {
		return nil, errors.New("security descriptor needs at least one SID")
	}
	if len(sids) > maxSDSIDs {
		return nil, fmt.Errorf("security descriptor: at most %d SIDs", maxSDSIDs)
	}
	system, _ := SIDBytes(SIDLocalSystem)
	var aces []byte
	for _, s := range sids {
		sid, err := SIDBytes(s)
		if err != nil {
			return nil, err
		}
		ace := make([]byte, 8, 8+len(sid))
		ace[0], ace[1] = 0, 0 // ACCESS_ALLOWED_ACE_TYPE, no flags
		binary.LittleEndian.PutUint16(ace[2:], uint16(8+len(sid)))
		binary.LittleEndian.PutUint32(ace[4:], ActrlMatchFilter)
		aces = append(aces, append(ace, sid...)...)
	}
	const (
		hdr             = 20
		seDACLPresent   = 0x0004
		seSelfRelative  = 0x8000
		aclRevision     = 2
		aclHeaderLength = 8
	)
	ownerOff := hdr
	groupOff := ownerOff + len(system)
	daclOff := groupOff + len(system)
	aclSize := aclHeaderLength + len(aces)
	b := make([]byte, daclOff+aclSize)
	b[0], b[1] = 1, 0
	binary.LittleEndian.PutUint16(b[2:], seDACLPresent|seSelfRelative)
	binary.LittleEndian.PutUint32(b[4:], uint32(ownerOff))
	binary.LittleEndian.PutUint32(b[8:], uint32(groupOff))
	binary.LittleEndian.PutUint32(b[12:], 0) // no SACL
	binary.LittleEndian.PutUint32(b[16:], uint32(daclOff))
	copy(b[ownerOff:], system)
	copy(b[groupOff:], system)
	acl := b[daclOff:]
	acl[0], acl[1] = aclRevision, 0
	binary.LittleEndian.PutUint16(acl[2:], uint16(aclSize))
	binary.LittleEndian.PutUint16(acl[4:], uint16(len(sids)))
	copy(acl[aclHeaderLength:], aces)
	return b, nil
}

// SDDL renders the descriptor MatchSecurityDescriptor builds for sids, for
// logs, records and documentation.
func SDDL(sids []string) string {
	var b strings.Builder
	b.WriteString("O:SYG:SYD:")
	for _, s := range sids {
		b.WriteString("(A;;CC;;;" + sddlAlias(s) + ")")
	}
	return b.String()
}

func sddlAlias(s string) string {
	switch strings.ToUpper(s) {
	case SIDLocalSystem:
		return "SY"
	case SIDLocalService:
		return "LS"
	case SIDNetworkService:
		return "NS"
	}
	return strings.ToUpper(s)
}
