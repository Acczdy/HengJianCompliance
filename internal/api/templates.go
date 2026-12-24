package api

import (
	"net/http"

	"data-security-assessor/internal/assess"
)

func (s *Server) handleGetAssessmentTemplate(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"name":    "assessment_record",
		"title":   "测评记录模板",
		"format":  "markdown",
		"content": assess.RecordTemplate(),
	})
}
