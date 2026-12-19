package handlers

import (
	"encoding/base64"
	"net/http"
	"strconv"
)

// pagedList takes the caller's already authorized, filtered and sorted rows.
// Older clients expect the entire list when they omit paging parameters.
func pagedList[T any](w http.ResponseWriter, r *http.Request, key string, items []T) (map[string]any, bool) {
	if items == nil {
		items = []T{}
	}
	query := r.URL.Query()
	if !query.Has("per_page") && !query.Has("cursor") && !query.Has("page") {
		return map[string]any{key: items}, true
	}
	if query.Has("cursor") && query.Has("page") {
		respondCodedError(w, http.StatusBadRequest, "invalid_page", "Send either page or cursor.")
		return nil, false
	}
	size, err := strconv.Atoi(query.Get("per_page"))
	if err != nil || size < 1 {
		size = 30
	}
	size = min(size, 100)
	start := 0
	if query.Has("cursor") {
		raw, decodeErr := base64.RawURLEncoding.DecodeString(query.Get("cursor"))
		offset, parseErr := strconv.Atoi(string(raw))
		if decodeErr != nil || parseErr != nil || offset < 1 {
			respondCodedError(w, http.StatusBadRequest, "invalid_cursor", "Invalid cursor.")
			return nil, false
		}
		start = min(offset, len(items))
	} else if page, err := strconv.Atoi(query.Get("page")); err == nil && page > 1 {
		// Clamp before multiplying so a large page number cannot wrap.
		start = len(items)
		if page-1 <= len(items)/size {
			start = (page - 1) * size
		}
	}
	end := min(start+size, len(items))
	result := map[string]any{key: items[start:end], "total_count": len(items)}
	if end < len(items) {
		result["next_cursor"] = base64.RawURLEncoding.EncodeToString([]byte(strconv.Itoa(end)))
	}
	return result, true
}
