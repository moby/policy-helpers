package dhi

import (
	"testing"
	"time"

	"github.com/sigstore/sigstore-go/pkg/root"
)

func TestTrustedRootPublicKeyVerifiers(t *testing.T) {
	material, err := TrustedRoot(&root.BaseTrustedMaterial{})
	if err != nil {
		t.Fatal(err)
	}

	verifier, err := material.PublicKeyVerifier("any hint")
	if err != nil {
		t.Fatal(err)
	}
	verifiers := material.PublicKeyVerifiers()
	if len(verifiers) != 1 || verifiers[0] != verifier {
		t.Fatalf("PublicKeyVerifiers() = %v, want the DHI verifier", verifiers)
	}
	if _, err := verifiers[0].PublicKey(); err != nil {
		t.Fatalf("getting DHI public key: %v", err)
	}
	if verifier.ValidAtTime(time.Unix(dhiEpoch-1, 0)) {
		t.Fatal("DHI verifier accepted a time before its validity period")
	}
	if !verifier.ValidAtTime(time.Unix(dhiEpoch, 0)) {
		t.Fatal("DHI verifier rejected the start of its validity period")
	}

	verifiers[0] = nil
	if material.PublicKeyVerifiers()[0] != verifier {
		t.Fatal("modifying the returned slice changed the trusted verifier")
	}
}
