package oauth

import "sync"

type Client struct {
	ID            string
	RedirectURIs  []string
	AllowedScopes []string
}

type ClientRegistry interface {
	GetClient(clientId string) (Client, bool)
}

type MemoryClientRegistry struct {
	mu      sync.RWMutex
	clients map[string]Client
}

func NewMemoryClientRegistry() *MemoryClientRegistry {
	return &MemoryClientRegistry{
		clients: make(map[string]Client),
	}
}

func (r *MemoryClientRegistry) Register(client Client) {
	r.mu.Lock()
	defer r.mu.Unlock()

	client.RedirectURIs = append([]string(nil), client.RedirectURIs...)
	client.AllowedScopes = append([]string(nil), client.AllowedScopes...)

	r.clients[client.ID] = client
}

func (r *MemoryClientRegistry) GetClient(clientId string) (Client, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	client, exists := r.clients[clientId]
	if !exists {
		return Client{}, false
	}

	client.RedirectURIs = append([]string(nil), client.RedirectURIs...)
	client.AllowedScopes = append([]string(nil), client.AllowedScopes...)

	return client, true
}

func (c Client) AllowsRedirectURI(uri string) bool {
	for _, allowed := range c.RedirectURIs {
		if uri == allowed {
			return true
		}
	}

	return false
}

func (c Client) AllowsScopes(requested []string) bool {
	for _, scope := range requested {
		allowed := false

		for _, registered := range c.AllowedScopes {
			if scope == registered {
				allowed = true
				break
			}
		}

		if !allowed {
			return false
		}
	}

	return true
}
