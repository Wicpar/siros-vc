package mdoc

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"
)

// mdocCurves are the curves ISO/IEC 18013-5 admits for an MSO signature and
// for a device key, paired with the COSE curve identifier and the COSE
// algorithm that goes with each. Taken from the package's own constants
// rather than written out again, so a change to either is a compile error
// here rather than a test that quietly agrees with itself.
var mdocCurves = []struct {
	name  string
	curve elliptic.Curve
	crv   int64
	alg   int64
}{
	{"P-256", elliptic.P256(), CurveP256, AlgorithmES256},
	{"P-384", elliptic.P384(), CurveP384, AlgorithmES384},
	{"P-521", elliptic.P521(), CurveP521, AlgorithmES512},
}

// iacaOnCurve builds a self-signed IACA root on the given curve.
//
// The package's existing helper fixes P-256, and the point of these tests is
// that the CA's curve and the end entity's curve are separate choices.
func iacaOnCurve(t *testing.T, curve elliptic.Curve) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()

	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatalf("generate IACA key on %s: %v", curve.Params().Name, err)
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			Country:      []string{"SE"},
			Organization: []string{"Test IACA"},
			CommonName:   "Test IACA Root",
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(20 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create IACA certificate on %s: %v", curve.Params().Name, err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse IACA certificate: %v", err)
	}
	return cert, key
}

// deviceAuthFor builds a device-signed structure and the MSO naming the key
// that signed it, for one device key.
func deviceAuthFor(t *testing.T, deviceKey *ecdsa.PrivateKey, transcript []byte) (*DocumentMdoc, *MobileSecurityObject) {
	t.Helper()

	coseKey, err := NewCOSEKeyFromECDSA(&deviceKey.PublicKey)
	if err != nil {
		t.Fatalf("device COSE key: %v", err)
	}

	mso := &MobileSecurityObject{
		Version:         "1.0",
		DigestAlgorithm: "SHA-256",
		DocType:         DocType,
		DeviceKeyInfo:   DeviceKeyInfo{DeviceKey: *coseKey},
		ValidityInfo: ValidityInfo{
			Signed:     time.Now(),
			ValidFrom:  time.Now().Add(-time.Hour),
			ValidUntil: time.Now().Add(365 * 24 * time.Hour),
		},
	}

	deviceSigned, err := NewDeviceAuthBuilder(DocType).
		WithSessionTranscript(transcript).
		WithDeviceKey(deviceKey).
		Build()
	if err != nil {
		t.Fatalf("build device auth: %v", err)
	}

	return &DocumentMdoc{DocType: DocType, DeviceSigned: *deviceSigned}, mso
}

func testTranscript(t *testing.T) []byte {
	t.Helper()
	transcript, err := BuildSessionTranscript([]byte("device engagement"), []byte("reader key"), nil)
	if err != nil {
		t.Fatalf("BuildSessionTranscript: %v", err)
	}
	return transcript
}

func verifierTrusting(t *testing.T, iacaCert *x509.Certificate) *Verifier {
	t.Helper()
	verifier, err := NewVerifier(VerifierConfig{
		TrustEvaluator:      createTestTrustEvaluatorFromIACA(iacaCert),
		SkipRevocationCheck: true,
	})
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	return verifier
}

// TestDeviceAuthRoundTripsOnEveryCurve is the point of the exercise: a
// device holding a P-384 or P-521 key authenticates, where the tests only
// ever covered P-256. The algorithm follows the key, so nothing here
// configures one.
func TestDeviceAuthRoundTripsOnEveryCurve(t *testing.T) {
	for _, tc := range mdocCurves {
		t.Run(tc.name, func(t *testing.T) {
			iacaCert, _ := iacaOnCurve(t, elliptic.P256())
			transcript := testTranscript(t)

			deviceKey, err := ecdsa.GenerateKey(tc.curve, rand.Reader)
			if err != nil {
				t.Fatalf("generate device key: %v", err)
			}

			doc, mso := deviceAuthFor(t, deviceKey, transcript)

			if err := verifierTrusting(t, iacaCert).VerifyDeviceAuth(doc, mso, transcript); err != nil {
				t.Errorf("VerifyDeviceAuth() on %s: %v", tc.name, err)
			}
		})
	}
}

// TestDeviceAuthRefusesAnotherKeysSignatureOnEveryCurve pins the refusal as
// well as the acceptance.
//
// Without it the test above would pass just as happily against a verifier
// that had stopped checking the signature on the wider curves: the device
// key in the MSO is replaced with a second key on the same curve, so the
// only thing separating this case from the one above is whether the
// signature is actually verified.
func TestDeviceAuthRefusesAnotherKeysSignatureOnEveryCurve(t *testing.T) {
	for _, tc := range mdocCurves {
		t.Run(tc.name, func(t *testing.T) {
			iacaCert, _ := iacaOnCurve(t, elliptic.P256())
			transcript := testTranscript(t)

			deviceKey, err := ecdsa.GenerateKey(tc.curve, rand.Reader)
			if err != nil {
				t.Fatalf("generate device key: %v", err)
			}
			otherKey, err := ecdsa.GenerateKey(tc.curve, rand.Reader)
			if err != nil {
				t.Fatalf("generate other key: %v", err)
			}

			doc, _ := deviceAuthFor(t, deviceKey, transcript)
			_, msoForOther := deviceAuthFor(t, otherKey, transcript)

			if err := verifierTrusting(t, iacaCert).VerifyDeviceAuth(doc, msoForOther, transcript); err == nil {
				t.Errorf("VerifyDeviceAuth() on %s accepted a signature from another key", tc.name)
			}
		})
	}
}

// TestIssuerAndDeviceCurvesAreIndependent covers the mixed pair that
// cose.go calls out: an issuer signing on one curve still receives mdocs
// from devices holding keys on another.
//
// The issuer's MSO is really signed and really verified, not just used to
// make a certificate. That is the half that matters for this fix: signing
// an MSO goes through the same signPayload as device authentication, so
// without an issuer signature on P-384 and P-521 the matrix below would
// pass while issuer signing stayed broken.
func TestIssuerAndDeviceCurvesAreIndependent(t *testing.T) {
	for _, issuer := range mdocCurves {
		for _, device := range mdocCurves {
			t.Run(issuer.name+"/"+device.name, func(t *testing.T) {
				iacaCert, iacaKey := iacaOnCurve(t, issuer.curve)

				issuerKey, err := ecdsa.GenerateKey(issuer.curve, rand.Reader)
				if err != nil {
					t.Fatalf("generate issuer key: %v", err)
				}
				dsCert := createTestDSCert(t, issuerKey, iacaCert, iacaKey)

				deviceKey, err := ecdsa.GenerateKey(device.curve, rand.Reader)
				if err != nil {
					t.Fatalf("generate device key: %v", err)
				}
				deviceCOSEKey, err := NewCOSEKeyFromECDSA(&deviceKey.PublicKey)
				if err != nil {
					t.Fatalf("device COSE key: %v", err)
				}

				builder := NewMSOBuilder(DocType).
					WithSigner(issuerKey, []*x509.Certificate{dsCert, iacaCert}).
					WithDeviceKey(deviceCOSEKey).
					WithValidity(time.Now().Add(-time.Hour), time.Now().Add(365*24*time.Hour))
				if err := builder.AddDataElement("org.iso.18013.5.1", "family_name", "Andersson"); err != nil {
					t.Fatalf("AddDataElement: %v", err)
				}

				// Signing the MSO is the issuer-side use of signPayload.
				signedMSO, nameSpaces, err := builder.Build()
				if err != nil {
					t.Fatalf("MSOBuilder.Build() with a %s issuer key: %v", issuer.name, err)
				}

				encoder, err := NewCBOREncoder()
				if err != nil {
					t.Fatalf("NewCBOREncoder: %v", err)
				}
				issuerAuthBytes, err := encoder.Marshal(signedMSO)
				if err != nil {
					t.Fatalf("marshal issuerAuth: %v", err)
				}

				elements := make(map[string][]any, len(nameSpaces))
				for ns, items := range nameSpaces {
					for _, item := range items {
						elements[ns] = append(elements[ns], item)
					}
				}

				verifier := verifierTrusting(t, iacaCert)

				// And verifying it is the issuer-side counterpart. A broken
				// ES384 or ES512 issuer signature fails here.
				mso, _, err := verifier.VerifyIssuerSigned(&IssuerSignedMdoc{
					NameSpaces: elements,
					IssuerAuth: issuerAuthBytes,
				}, DocType)
				if err != nil {
					t.Fatalf("VerifyIssuerSigned() with a %s issuer key: %v", issuer.name, err)
				}

				// The device authenticates against the MSO the issuer
				// actually signed, rather than one assembled by the test.
				transcript := testTranscript(t)
				deviceSigned, err := NewDeviceAuthBuilder(DocType).
					WithSessionTranscript(transcript).
					WithDeviceKey(deviceKey).
					Build()
				if err != nil {
					t.Fatalf("build device auth: %v", err)
				}
				doc := &DocumentMdoc{DocType: DocType, DeviceSigned: *deviceSigned}

				if err := verifier.VerifyDeviceAuth(doc, mso, transcript); err != nil {
					t.Errorf("VerifyDeviceAuth() issuer %s / device %s: %v", issuer.name, device.name, err)
				}
			})
		}
	}
}

// TestCOSEKeyRoundTripsOnEveryCurve checks the COSE_Key conversion both
// ways, which is what carries the device key into the MSO.
func TestCOSEKeyRoundTripsOnEveryCurve(t *testing.T) {
	for _, tc := range mdocCurves {
		t.Run(tc.name, func(t *testing.T) {
			key, err := ecdsa.GenerateKey(tc.curve, rand.Reader)
			if err != nil {
				t.Fatalf("generate key: %v", err)
			}

			coseKey, err := NewCOSEKeyFromECDSA(&key.PublicKey)
			if err != nil {
				t.Fatalf("NewCOSEKeyFromECDSA: %v", err)
			}
			if coseKey.Crv != tc.crv {
				t.Errorf("Crv = %d, want %d", coseKey.Crv, tc.crv)
			}

			back, err := coseKey.toECDSAPublicKey()
			if err != nil {
				t.Fatalf("toECDSAPublicKey: %v", err)
			}
			if !back.Equal(&key.PublicKey) {
				t.Errorf("round trip on %s did not return the same public key", tc.name)
			}
		})
	}
}

// TestCOSEKeyCoordinatesAreFixedWidthOnEveryCurve pins the padding, which
// RFC 9052 section 7.1.1 makes mandatory: EC2 coordinates are the fixed
// width of the curve's field, not the big-endian minimum.
//
// The coordinates here are deliberately tiny rather than from a real key.
// A generated key produces a short coordinate about once in 256, so a test
// over real keys would pass almost always and fail at random; a coordinate
// of 1 makes the padding the only thing under test and makes the result the
// same every run. NewCOSEKeyFromECDSA does not check that the point is on
// the curve, which is what lets the case be written at all.
func TestCOSEKeyCoordinatesAreFixedWidthOnEveryCurve(t *testing.T) {
	for _, tc := range mdocCurves {
		t.Run(tc.name, func(t *testing.T) {
			want := (tc.curve.Params().BitSize + 7) / 8

			coseKey, err := NewCOSEKeyFromECDSA(&ecdsa.PublicKey{
				Curve: tc.curve,
				X:     big.NewInt(1),
				Y:     big.NewInt(1),
			})
			if err != nil {
				t.Fatalf("NewCOSEKeyFromECDSA: %v", err)
			}

			if len(coseKey.X) != want {
				t.Errorf("len(X) = %d, want %d", len(coseKey.X), want)
			}
			if len(coseKey.Y) != want {
				t.Errorf("len(Y) = %d, want %d", len(coseKey.Y), want)
			}
		})
	}
}
