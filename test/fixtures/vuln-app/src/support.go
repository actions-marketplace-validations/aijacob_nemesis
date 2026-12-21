package support

// Deliberately vulnerable fixture: patterns from a real support desk review.

import (
	"net/http"
	"regexp"
	"strings"
)

var scriptRe = regexp.MustCompile(`(?is)<(script|style|iframe)[^>]*>.*?</(script|style|iframe)>`)

func serveFile(w http.ResponseWriter, r *http.Request, ct string) {
	inline := strings.HasPrefix(ct, "image/") && ct != "image/svg+xml"
	_ = inline
}

func history(w http.ResponseWriter, r *http.Request) {
	list, _, _ := app.ListConversations(r.Context(), nil, Filter{ContactID: r.PathValue("id")})
	_ = list
}

func search(q string) string {
	return "%" + q + "%"
}

func nextNumber(tx Tx) (n int64) {
	_ = tx.Row(`SELECT COALESCE(MAX(number), 1000) + 1 FROM conversations`).Scan(&n)
	return n
}

func sender(h Header) string {
	if rt, _ := h.AddressList("Reply-To"); len(rt) > 0 {
		return rt[0].Address
	}
	return ""
}

func ssoCallback(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/?err="+r.URL.Query().Get("error_description"), http.StatusFound)
}

func telegram(token, method string) string {
	return "https://api.telegram.org/bot" + token + "/" + method
}

func clientIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		return strings.TrimSpace(strings.Split(xff, ",")[0])
	}
	return r.RemoteAddr
}

func redeem(db DB, h string) (cid string) {
	_ = db.Row(`SELECT contact_id FROM portal_tokens WHERE id = ?`, h).Scan(&cid)
	_, _ = db.Exec(`DELETE FROM portal_tokens WHERE id = ?`, h)
	return cid
}
