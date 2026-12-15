package pki

import (
	"crypto/ecdh"
	"crypto/elliptic"
	"encoding/asn1"
	"testing"
)

// An uncompressed P-521 point is 133 bytes, past what a short-form DER
// length can express. The previous wrapper refused anything over 127, so
// every P-521 agreement would have failed with an error about DER rather
// than about curves - and only on P-521, which is exactly the kind of gap
// that survives a test suite built around P-256.
func TestDerOctetStringCoversEveryCurvesPoint(t *testing.T) {
	for _, curve := range []elliptic.Curve{elliptic.P256(), elliptic.P384(), elliptic.P521()} {
		t.Run(curve.Params().Name, func(t *testing.T) {
			pointLen := 1 + 2*fieldSize(curve)
			point := make([]byte, pointLen)
			point[0] = 0x04

			wrapped, err := derOctetString(point)
			if err != nil {
				t.Fatalf("refused a %d-byte %s point: %v", pointLen, curve.Params().Name, err)
			}

			// Parsed back with a real DER parser rather than by eye, so a
			// hand-rolled length that merely looks right does not pass.
			var out []byte
			rest, err := asn1.Unmarshal(wrapped, &out)
			if err != nil {
				t.Fatalf("the wrapper does not parse as DER: %v", err)
			}
			if len(rest) != 0 {
				t.Errorf("%d trailing bytes after the OCTET STRING", len(rest))
			}
			if len(out) != pointLen {
				t.Fatalf("unwrapped %d bytes, want %d", len(out), pointLen)
			}
		})
	}
}

// The boundary between the two length forms, which is where an off-by-one
// would sit.
func TestDerOctetStringLengthForms(t *testing.T) {
	for _, n := range []int{0, 1, 127, 128, 255, 256, 1000} {
		var out []byte
		wrapped, err := derOctetString(make([]byte, n))
		if err != nil {
			t.Fatalf("%d bytes: %v", n, err)
		}
		rest, err := asn1.Unmarshal(wrapped, &out)
		if err != nil || len(rest) != 0 || len(out) != n {
			t.Errorf("%d bytes: round-trip failed (err=%v rest=%d got=%d)", n, err, len(rest), len(out))
		}
	}
}

func TestFieldSizeMatchesTheCurve(t *testing.T) {
	for curve, want := range map[elliptic.Curve]int{
		elliptic.P256(): 32,
		elliptic.P384(): 48,
		elliptic.P521(): 66, // 521 bits rounds up to 66 bytes, not 65
	} {
		if got := fieldSize(curve); got != want {
			t.Errorf("%s: fieldSize = %d, want %d", curve.Params().Name, got, want)
		}
	}
}

func TestECDHCurveFor(t *testing.T) {
	for curve, want := range map[elliptic.Curve]ecdh.Curve{
		elliptic.P256(): ecdh.P256(),
		elliptic.P384(): ecdh.P384(),
		elliptic.P521(): ecdh.P521(),
	} {
		got, err := ecdhCurveFor(curve)
		if err != nil {
			t.Errorf("%s: %v", curve.Params().Name, err)
			continue
		}
		if got != want {
			t.Errorf("%s: mapped to the wrong ecdh curve", curve.Params().Name)
		}
	}

	// P-224 is a real curve that crypto/ecdh does not implement. Refusing it
	// here is what keeps the error about ECDH rather than a nil dereference
	// further in.
	if _, err := ecdhCurveFor(elliptic.P224()); err == nil {
		t.Error("P-224 was accepted for ECDH")
	}
}
