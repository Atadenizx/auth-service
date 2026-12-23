package main

import (
	"fmt"

	"batuhanatadeniz.com/auth-service/internal/oauth"
)

func main() {
	verifier, err := oauth.GenerateCodeVerifier()
	if err != nil {
		panic(err)
	}

	challenge := oauth.GenerateCodeChallenge(verifier)

	fmt.Println("Verifier:", verifier)
	fmt.Println("Challenge:", challenge)
	fmt.Println("Valid:", oauth.VerifyCodeChallenge(verifier, challenge))
}
