package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"log"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

type User struct {
	ID           int    `json:"id"`
	Email        string `json:"email"`
	PasswordHash []byte `json:"-"`
}

type Post struct {
	ID        int       `json:"id"`
	Title     string    `json:"title"`
	Content   string    `json:"content"`
	AuthorID  int       `json:"authorId"`
	CreatedAt time.Time `json:"createdAt"`
}

type SimilarPost struct {
	ID    int    `json:"id"`
	Title string `json:"title"`
}

type postResponse struct {
	Post         Post          `json:"post"`
	SimilarPosts []SimilarPost `json:"similarPosts"`
}

type store struct {
	sync.Mutex
	nextUserID int
	nextPostID int
	users      map[string]User
	posts      []Post
	tokens     map[string]int
}

func newStore() *store {
	return &store{
		nextUserID: 1,
		nextPostID: 1,
		users:      make(map[string]User),
		posts:      []Post{},
		tokens:     make(map[string]int),
	}
}

func main() {
	s := newStore()

	mux := http.NewServeMux()
	mux.HandleFunc("/api/register", s.handleRegister)
	mux.HandleFunc("/api/login", s.handleLogin)
	mux.HandleFunc("/api/posts", s.handlePosts)
	mux.HandleFunc("/api/posts/", s.handlePostByID)

	staticDir := filepath.Join("web")
	mux.Handle("/", http.FileServer(http.Dir(staticDir)))

	log.Println("listening on :8080")
	if err := http.ListenAndServe(":8080", logRequests(mux)); err != nil {
		log.Fatal(err)
	}
}

func logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.Printf("%s %s", r.Method, r.URL.Path)
		next.ServeHTTP(w, r)
	})
}

func (s *store) handleRegister(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var payload struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	payload.Email = strings.TrimSpace(strings.ToLower(payload.Email))
	if payload.Email == "" || payload.Password == "" {
		writeError(w, http.StatusBadRequest, "email and password required")
		return
	}

	s.Lock()
	defer s.Unlock()
	if _, exists := s.users[payload.Email]; exists {
		writeError(w, http.StatusConflict, "email already registered")
		return
	}

	hash := hashPassword(payload.Password, payload.Email)
	user := User{ID: s.nextUserID, Email: payload.Email, PasswordHash: []byte(hash)}
	s.nextUserID++
	s.users[payload.Email] = user

	writeJSON(w, http.StatusCreated, map[string]any{"id": user.ID, "email": user.Email})
}

func (s *store) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var payload struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	payload.Email = strings.TrimSpace(strings.ToLower(payload.Email))

	s.Lock()
	user, exists := s.users[payload.Email]
	s.Unlock()
	if !exists {
		writeError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}
	if !comparePassword(string(user.PasswordHash), payload.Password, user.Email) {
		writeError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}

	token := randomToken(32)
	s.Lock()
	s.tokens[token] = user.ID
	s.Unlock()
	writeJSON(w, http.StatusOK, map[string]string{"token": token})
}

func (s *store) handlePosts(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		query := strings.TrimSpace(r.URL.Query().Get("search"))
		writeJSON(w, http.StatusOK, s.searchPosts(query))
	case http.MethodPost:
		userID, ok := s.requireAuth(w, r)
		if !ok {
			return
		}
		var payload struct {
			Title   string `json:"title"`
			Content string `json:"content"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			writeError(w, http.StatusBadRequest, "invalid json")
			return
		}
		payload.Title = strings.TrimSpace(payload.Title)
		payload.Content = strings.TrimSpace(payload.Content)
		if payload.Title == "" || payload.Content == "" {
			writeError(w, http.StatusBadRequest, "title and content required")
			return
		}
		post := s.addPost(userID, payload.Title, payload.Content)
		writeJSON(w, http.StatusCreated, post)
	default:
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *store) handlePostByID(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	idStr := strings.TrimPrefix(r.URL.Path, "/api/posts/")
	id, err := strconv.Atoi(idStr)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid post id")
		return
	}

	post, ok := s.findPost(id)
	if !ok {
		writeError(w, http.StatusNotFound, "post not found")
		return
	}
	response := postResponse{
		Post:         post,
		SimilarPosts: s.similarPosts(post),
	}
	writeJSON(w, http.StatusOK, response)
}

func (s *store) requireAuth(w http.ResponseWriter, r *http.Request) (int, bool) {
	auth := r.Header.Get("Authorization")
	parts := strings.Fields(auth)
	if len(parts) != 2 || strings.ToLower(parts[0]) != "bearer" {
		writeError(w, http.StatusUnauthorized, "missing or invalid authorization header")
		return 0, false
	}
	token := parts[1]
	s.Lock()
	userID, ok := s.tokens[token]
	s.Unlock()
	if !ok {
		writeError(w, http.StatusUnauthorized, "invalid token")
		return 0, false
	}
	return userID, true
}

func (s *store) addPost(userID int, title, content string) Post {
	s.Lock()
	defer s.Unlock()
	post := Post{ID: s.nextPostID, Title: title, Content: content, AuthorID: userID, CreatedAt: time.Now()}
	s.nextPostID++
	s.posts = append([]Post{post}, s.posts...)
	return post
}

func (s *store) searchPosts(query string) []Post {
	s.Lock()
	defer s.Unlock()
	if query == "" {
		return append([]Post(nil), s.posts...)
	}
	query = strings.ToLower(query)
	results := make([]Post, 0)
	for _, post := range s.posts {
		if strings.Contains(strings.ToLower(post.Title), query) || strings.Contains(strings.ToLower(post.Content), query) {
			results = append(results, post)
		}
	}
	return results
}

func (s *store) findPost(id int) (Post, bool) {
	s.Lock()
	defer s.Unlock()
	for _, post := range s.posts {
		if post.ID == id {
			return post, true
		}
	}
	return Post{}, false
}

func (s *store) similarPosts(target Post) []SimilarPost {
	s.Lock()
	defer s.Unlock()
	targetTokens := tokenSet(target.Title + " " + target.Content)
	scored := make([]SimilarPost, 0)
	for _, post := range s.posts {
		if post.ID == target.ID {
			continue
		}
		score := overlapScore(targetTokens, tokenSet(post.Title+" "+post.Content))
		if score > 0 {
			scored = append(scored, SimilarPost{ID: post.ID, Title: post.Title})
		}
	}
	return scored
}

func tokenSet(text string) map[string]struct{} {
	parts := strings.FieldsFunc(strings.ToLower(text), func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9')
	})
	set := make(map[string]struct{}, len(parts))
	for _, part := range parts {
		if len(part) < 3 {
			continue
		}
		set[part] = struct{}{}
	}
	return set
}

func overlapScore(a, b map[string]struct{}) int {
	score := 0
	for token := range a {
		if _, ok := b[token]; ok {
			score++
		}
	}
	return score
}

func randomToken(length int) string {
	b := make([]byte, length)
	if _, err := rand.Read(b); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 10)
	}
	return hex.EncodeToString(b)
}

func hashPassword(password, email string) string {
	salted := strings.ToLower(strings.TrimSpace(email)) + ":" + password
	sum := sha256.Sum256([]byte(salted))
	return base64.StdEncoding.EncodeToString(sum[:])
}

func comparePassword(hash, password, email string) bool {
	return hash == hashPassword(password, email)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(payload); err != nil {
		log.Printf("encode error: %v", err)
	}
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}
