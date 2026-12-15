package pki

import (
	"bytes"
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

// The 0x04 ambiguity, which is the bug this file exists to prevent and was
// until now the one thing not covered: the DER tests above exercise
// writing, and the SoftHSM integration tests only ever read DER-wrapped
// attributes, so nothing pinned the raw-point path.
//
// A raw uncompressed point already begins 0x04, the uncompressed marker.
// When its second byte also happens to equal len-2 it parses perfectly well
// as a DER OCTET STRING, and a parser that unwraps on the tag alone takes
// two bytes off a point that was never wrapped. For P-256 that is a second
// byte of 0x3f, which is 63, which is 65-2: roughly one key in 256.
func TestRawPointThatAlsoParsesAsAnOctetString(t *testing.T) {
	for _, curve := range []elliptic.Curve{elliptic.P256(), elliptic.P384(), elliptic.P521()} {
		t.Run(curve.Params().Name, func(t *testing.T) {
			want := 1 + 2*fieldSize(curve)

			raw := make([]byte, want)
			raw[0] = 0x04
			// Set the bytes after the tag to exactly the length header
			// that makes the remainder look like an OCTET STRING body.
			// Which header that is depends on the curve: a short-form
			// length only reaches 127, so P-256 (63) and P-384 (95) land
			// there, while P-521 needs the long form - 0x81 then 130,
			// for 1 + 2 + 130 = 133. A parser that unwraps on the tag
			// alone is fooled by both.
			if body := want - 2; body <= 127 {
				raw[1] = byte(body)
			} else {
				raw[1] = 0x81
				raw[2] = byte(want - 3)
			}
			for i := 3; i < want; i++ {
				raw[i] = byte(i)
			}

			// Confirm the trap is actually set: this really must be
			// parseable as DER, or the test proves nothing.
			var unwrapped []byte
			if rest, err := asn1.Unmarshal(raw, &unwrapped); err != nil || len(rest) != 0 {
				t.Fatalf("fixture does not parse as an OCTET STRING, so it does not test the ambiguity (err=%v)", err)
			}
			if len(unwrapped) == want {
				t.Fatalf("fixture unwraps to the full length, so unwrapping would not corrupt it")
			}

			got, err := ecPointFromAttribute(raw, curve)
			if err != nil {
				t.Fatalf("a raw %d-byte point was refused: %v", want, err)
			}
			if !bytes.Equal(got, raw) {
				t.Fatalf("a raw point was altered: got %d bytes starting %#x, want the %d bytes it was given",
					len(got), got[:2], want)
			}
		})
	}
}

// The other side of the same coin: a point that genuinely is wrapped must be
// unwrapped, in both length forms. P-521 is the long-form case.
func TestWrappedPointIsUnwrapped(t *testing.T) {
	for _, curve := range []elliptic.Curve{elliptic.P256(), elliptic.P384(), elliptic.P521()} {
		t.Run(curve.Params().Name, func(t *testing.T) {
			want := 1 + 2*fieldSize(curve)
			point := make([]byte, want)
			point[0] = 0x04
			for i := 1; i < want; i++ {
				point[i] = byte(255 - i)
			}

			wrapped, err := asn1.Marshal(point)
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}

			got, err := ecPointFromAttribute(wrapped, curve)
			if err != nil {
				t.Fatalf("a wrapped point was refused: %v", err)
			}
			if !bytes.Equal(got, point) {
				t.Fatalf("unwrapped to the wrong bytes")
			}
		})
	}
}

// Neither a truncated nor an over-long attribute may be accepted, whatever
// it begins with: the length is what decides, and "cannot tell" must refuse.
func TestEcPointFromAttributeRefusesTheWrongLength(t *testing.T) {
	curve := elliptic.P256()
	want := 1 + 2*fieldSize(curve)

	for name, raw := range map[string][]byte{
		"empty":    {},
		"one byte": {0x04},
		"short by one": func() []byte {
			b := make([]byte, want-1)
			b[0] = 0x04
			return b
		}(),
		"long by one": func() []byte {
			b := make([]byte, want+1)
			b[0] = 0x04
			return b
		}(),
		"right length, compressed": func() []byte {
			b := make([]byte, want)
			b[0] = 0x02
			return b
		}(),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ecPointFromAttribute(raw, curve); err == nil {
				t.Fatalf("a %d-byte attribute was accepted for a curve wanting %d", len(raw), want)
			}
		})
	}
}

// A nil curve must refuse rather than panic: "cannot tell" is a refusal.
func TestEcPointFromAttributeRefusesANilCurve(t *testing.T) {
	if _, err := ecPointFromAttribute([]byte{0x04, 0x01, 0x02}, nil); err == nil {
		t.Fatal("a nil curve was accepted")
	}
}

// derOctetString handles three length forms and refuses past them. No curve
// comes close to the limit, but the refusal is the branch that keeps a
// silent truncation from being the alternative: byte(len(b)>>8) would wrap
// and produce a valid-looking header for the wrong length.
func TestDerOctetStringRefusesWhatItCannotExpress(t *testing.T) {
	if _, err := derOctetString(make([]byte, 0x10000)); err == nil {
		t.Fatal("65536 bytes were wrapped, so the length header silently wrapped too")
	}
	// The boundary just below must still work, and in the two-byte form.
	out, err := derOctetString(make([]byte, 0xffff))
	if err != nil {
		t.Fatalf("65535 bytes refused: %v", err)
	}
	if out[0] != 0x04 || out[1] != 0x82 || out[2] != 0xff || out[3] != 0xff {
		t.Fatalf("wrong header for the largest expressible length: % x", out[:4])
	}
	if len(out) != 4+0xffff {
		t.Fatalf("got %d bytes, want %d", len(out), 4+0xffff)
	}
}
