package token

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"
)

const jwtTTL = 30 * time.Minute

func TestJWTPayload(t *testing.T) {
	now := time.Now()

	payload := JWTPayload{
		Issuer:     "BE",
		Subject:    "SubjectBE",
		Audience:   "AudcienceBE",
		Expiration: now.Add(jwtTTL).Unix(),
		IssuedAt:   now.Unix(),
		NotBefore:  now.Unix(),
		JWTID:      "JWTID123",
		Scope:      "ScopeBE",
	}

	byteSlice, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("error during marshalling %v", err)
	}

	var JWTPayload JWTPayload

	err = json.Unmarshal(byteSlice, &JWTPayload)
	if err != nil {
		t.Fatalf("error during unmarshalling %v", err)
	}

	if JWTPayload != payload {
		t.Fatal("JSON structs are not equal")
	}

	if expType := reflect.TypeOf(JWTPayload.Expiration).Kind(); expType != reflect.Int64 {
		t.Fatalf("expected int64, got %v", expType)
	}
}
