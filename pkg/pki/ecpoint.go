package pki

import (
	"crypto/elliptic"
	"encoding/asn1"
	"fmt"
)

// ecPointFromAttribute turns a CKA_EC_POINT attribute into the uncompressed
// point it holds.
//
// There were two hand-rolled versions of this, and between them they had
// both of the bugs the job invites.
//
// The first is the length form. PKCS#11 modules differ over whether they
// wrap the point in a DER OCTET STRING, and both copies read the length as
// a single byte. That holds to 127 bytes, so it covers P-256 (65) and P-384
// (97) and fails on P-521, whose uncompressed point is 133 bytes and whose
// length is therefore written long-form as 81 85. Stripping two bytes then
// left the point starting 0x85, and SoftHSM2 refused every P-521 key with a
// complaint about the point format. Parsing with encoding/asn1 handles both
// forms and is not a thing to hand-roll twice.
//
// The second is that 0x04 means two things: it is the OCTET STRING tag and
// it is the uncompressed-point marker. One copy unwrapped whenever the
// first byte was 0x04, so a raw point whose second byte happened to equal
// len(point)-2 was silently truncated - about one key in 256. The length is
// what settles it, and it is checked first: a buffer already the right size
// for the curve is the point itself, whatever it begins with.
func ecPointFromAttribute(raw []byte, curve elliptic.Curve) ([]byte, error) {
	if curve == nil {
		return nil, fmt.Errorf("no curve for the EC point")
	}
	want := 1 + 2*((curve.Params().BitSize+7)/8)

	point := raw
	if len(point) != want {
		var unwrapped []byte
		if rest, err := asn1.Unmarshal(raw, &unwrapped); err == nil && len(rest) == 0 {
			point = unwrapped
		}
	}

	if len(point) != want {
		return nil, fmt.Errorf("invalid EC point length: got %d bytes, expected %d bytes for %s",
			len(point), want, curve.Params().Name)
	}
	if point[0] != 0x04 {
		return nil, fmt.Errorf("invalid EC point format: expected uncompressed (0x04), got 0x%02x", point[0])
	}
	return point, nil
}
