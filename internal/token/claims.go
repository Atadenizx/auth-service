package token

/*
Claim	Meaning
iss	Issuer — who created the token
sub	Subject — which user the token represents
aud	Audience — which API is supposed to accept it
exp	Expiration timestamp
iat	Issued-at timestamp
nbf	Not-before timestamp
jti	Unique token identifier
*/

type JWTHeader struct {
	Alg  string `json:"alg"` // signing algo, EdDSA
	Type string `json:"typ"` // token type jwt
	Kid  string `json:"kid"` // key identifier, identifies which public key verifies the signature
}

type JWTPayload struct {
	Issuer     string `json:"iss"`
	Subject    string `json:"sub"`
	Audience   string `json:"aud"`
	Expiration int64  `json:"exp"`
	IssuedAt   int64  `json:"iat"` // when the token is issued
	NotBefore  int64  `json:"nbf"` // when the token becomes valid
	JWTID      string `json:"jti"`
	Scope      string `json:"scope"`
}
