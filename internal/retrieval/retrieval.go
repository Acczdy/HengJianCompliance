package retrieval

import (
	"math"
	"sort"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"data-security-assessor/internal/model"
	"data-security-assessor/internal/store"
)

type Service struct {
	store *store.Store

	mu    sync.RWMutex
	dirty bool
	index *bm25Index
}

func New(st *store.Store) *Service {
	return &Service{store: st, dirty: true}
}

func (s *Service) Invalidate() {
	s.mu.Lock()
	s.dirty = true
	s.mu.Unlock()
}

type Hit struct {
	DocID      string      `json:"doc_id"`
	DocName    string      `json:"doc_name"`
	ChunkIndex int         `json:"chunk_index"`
	Score      float64     `json:"score"`
	Text       string      `json:"text"`
	Chunk      model.Chunk `json:"-"`
}

type indexedChunk struct {
	docID      string
	docName    string
	chunkIndex int
	text       string
	lower      string
	tf         map[string]int
	length     int
}

type bm25Index struct {
	chunks []indexedChunk
	df     map[string]int
	avgdl  float64
}

// ChunkText splits text into overlapping chunks, preferring paragraph/sentence boundaries.
func ChunkText(text string, maxRunes, overlapRunes int) []model.Chunk {
	if maxRunes <= 0 {
		maxRunes = 1000
	}
	if overlapRunes < 0 || overlapRunes >= maxRunes {
		overlapRunes = maxRunes / 8
	}
	r := []rune(text)
	n := len(r)
	if n == 0 {
		return []model.Chunk{}
	}
	bytePos := make([]int, n+1)
	for i, ch := range r {
		bytePos[i+1] = bytePos[i] + utf8.RuneLen(ch)
	}
	var out []model.Chunk
	start := 0
	for start < n {
		end := start + maxRunes
		if end > n {
			end = n
		}
		if end < n {
			best := -1
			lowerBound := start + maxRunes/2
			for i := end - 1; i >= lowerBound; i-- {
				if r[i] == '\n' || r[i] == '。' || r[i] == '；' || r[i] == ';' || r[i] == '.' || r[i] == '!' || r[i] == '?' || r[i] == '！' || r[i] == '？' {
					best = i + 1
					break
				}
			}
			if best > start {
				end = best
			}
		}
		chunkText := strings.TrimSpace(string(r[start:end]))
		if chunkText != "" {
			out = append(out, model.Chunk{
				Index: len(out),
				Text:  chunkText,
				Start: bytePos[start],
				End:   bytePos[end],
			})
		}
		if end >= n {
			break
		}
		next := end - overlapRunes
		if next <= start {
			next = end
		}
		start = next
	}
	return out
}

func isCJK(r rune) bool {
	return unicode.Is(unicode.Han, r) || unicode.Is(unicode.Hiragana, r) || unicode.Is(unicode.Katakana, r) || unicode.Is(unicode.Hangul, r)
}

// Tokenize produces ASCII words and CJK bigrams (single rune for one-char runs).
func Tokenize(s string) []string {
	s = strings.ToLower(s)
	var tokens []string
	var word []rune
	var cjk []rune
	flushWord := func() {
		if len(word) > 0 {
			tokens = append(tokens, string(word))
			word = word[:0]
		}
	}
	flushCJK := func() {
		if len(cjk) == 0 {
			return
		}
		if len(cjk) == 1 {
			tokens = append(tokens, string(cjk))
		} else {
			for i := 0; i+1 < len(cjk); i++ {
				tokens = append(tokens, string(cjk[i:i+2]))
			}
		}
		cjk = cjk[:0]
	}
	for _, r := range s {
		switch {
		case isCJK(r):
			flushWord()
			cjk = append(cjk, r)
		case unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' || r == '-':
			flushCJK()
			word = append(word, r)
		default:
			flushWord()
			flushCJK()
		}
	}
	flushWord()
	flushCJK()
	return tokens
}

func (s *Service) ensureIndex() *bm25Index {
	s.mu.RLock()
	if !s.dirty && s.index != nil {
		idx := s.index
		s.mu.RUnlock()
		return idx
	}
	s.mu.RUnlock()

	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.dirty && s.index != nil {
		return s.index
	}
	metas, _ := s.store.ListEvidence()
	idx := &bm25Index{df: map[string]int{}}
	totalLen := 0
	for _, m := range metas {
		doc, err := s.store.GetEvidence(m.ID)
		if err != nil {
			continue
		}
		for _, c := range doc.Chunks {
			tokens := Tokenize(c.Text)
			if len(tokens) == 0 {
				continue
			}
			tf := map[string]int{}
			for _, t := range tokens {
				tf[t]++
			}
			ic := indexedChunk{
				docID:      doc.ID,
				docName:    doc.Name,
				chunkIndex: c.Index,
				text:       c.Text,
				lower:      strings.ToLower(c.Text),
				tf:         tf,
				length:     len(tokens),
			}
			idx.chunks = append(idx.chunks, ic)
			for t := range tf {
				idx.df[t]++
			}
			totalLen += len(tokens)
		}
	}
	if len(idx.chunks) > 0 {
		idx.avgdl = float64(totalLen) / float64(len(idx.chunks))
	}
	s.index = idx
	s.dirty = false
	return idx
}

func (s *Service) Search(query string, docIDs []string, topK int) []Hit {
	query = strings.TrimSpace(query)
	if query == "" {
		return []Hit{}
	}
	if topK <= 0 {
		topK = 6
	}
	if topK > 50 {
		topK = 50
	}
	idx := s.ensureIndex()
	if len(idx.chunks) == 0 {
		return []Hit{}
	}
	filter := map[string]bool{}
	for _, id := range docIDs {
		if id = strings.TrimSpace(id); id != "" {
			filter[id] = true
		}
	}
	qTokens := Tokenize(query)
	if len(qTokens) == 0 {
		return []Hit{}
	}
	qSeen := map[string]bool{}
	var terms []string
	for _, t := range qTokens {
		if !qSeen[t] {
			qSeen[t] = true
			terms = append(terms, t)
		}
	}
	n := float64(len(idx.chunks))
	k1, b := 1.5, 0.75
	qLower := strings.ToLower(strings.Join(strings.Fields(query), " "))
	var hits []Hit
	for _, c := range idx.chunks {
		if len(filter) > 0 && !filter[c.docID] {
			continue
		}
		var score float64
		for _, t := range terms {
			tf := c.tf[t]
			if tf == 0 {
				continue
			}
			df := float64(idx.df[t])
			idf := math.Log(1 + (n-df+0.5)/(df+0.5))
			dl := float64(c.length)
			score += idf * float64(tf) * (k1 + 1) / (float64(tf) + k1*(1-b+b*dl/idx.avgdl))
		}
		if score <= 0 {
			continue
		}
		if len(qLower) >= 2 && strings.Contains(c.lower, qLower) {
			score *= 1.35
		}
		hits = append(hits, Hit{
			DocID:      c.docID,
			DocName:    c.docName,
			ChunkIndex: c.chunkIndex,
			Score:      score,
			Text:       c.text,
			Chunk:      model.Chunk{Index: c.chunkIndex, Text: c.text},
		})
	}
	sort.SliceStable(hits, func(i, j int) bool {
		if hits[i].Score == hits[j].Score {
			return hits[i].DocName < hits[j].DocName
		}
		return hits[i].Score > hits[j].Score
	})
	// Keep results diverse: cap per-document hits, then backfill.
	if len(hits) > topK && topK >= 4 {
		var out []Hit
		counts := map[string]int{}
		rest := make([]Hit, 0, len(hits))
		for _, h := range hits {
			if counts[h.DocID] < 2 {
				out = append(out, h)
				counts[h.DocID]++
				if len(out) == topK {
					return out
				}
			} else {
				rest = append(rest, h)
			}
		}
		for _, h := range rest {
			if len(out) >= topK {
				break
			}
			out = append(out, h)
		}
		return out
	}
	if len(hits) > topK {
		hits = hits[:topK]
	}
	return hits
}
