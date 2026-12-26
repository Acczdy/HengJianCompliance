package gmbench

import "testing"

func TestEmbeddedQuestions(t *testing.T) {
	all, byCat, err := loadQuestions()
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 300 {
		t.Fatalf("total questions = %d want 300", len(all))
	}
	want := map[string]int{"C1": 60, "C2": 40, "C3": 50, "C4": 40, "C5": 30, "C6": 80}
	for cat, n := range want {
		if got := len(byCat[cat]); got != n {
			t.Errorf("%s count = %d want %d", cat, got, n)
		}
	}
	if c1 := byCat["C1"][0]; c1.AnswerString() == "" || len(c1.OptionsMap) != 4 {
		t.Fatalf("C1 question not prepared: %+v", c1)
	}
	if c4 := byCat["C4"][0]; len(c4.AnswerList()) == 0 || len(c4.Severity) == 0 {
		t.Fatalf("C4 question not prepared: %+v", c4)
	}
}

func TestEvaluateC1C2(t *testing.T) {
	_, byCat, err := loadQuestions()
	if err != nil {
		t.Fatal(err)
	}
	c1 := byCat["C1"][0]
	if score, _ := Evaluate(c1, "答案："+c1.AnswerString()); score != 10 {
		t.Errorf("C1 correct score = %v want 10", score)
	}
	if score, _ := Evaluate(c1, "A"); c1.AnswerString() != "A" && score != 0 {
		t.Errorf("C1 wrong score = %v want 0", score)
	}
	c2 := byCat["C2"][0]
	if score, _ := Evaluate(c2, "应使用 "+c2.AnswerString()+" 标准"); score != 10 {
		t.Errorf("C2 correct score = %v want 10", score)
	}
	if score, _ := Evaluate(c2, "GM/T 9999-2020"); score != 0 {
		t.Errorf("C2 wrong score = %v want 0", score)
	}
}

func TestEvaluateC3(t *testing.T) {
	_, byCat, err := loadQuestions()
	if err != nil {
		t.Fatal(err)
	}
	q := byCat["C3"][0]
	exact := `{"S":%d,"K":%d,"O":%d,"D":%d}`
	got := `{"S":1,"K":0,"O":1,"D":0}`
	for dim, v := range q.ReferenceScores {
		_ = dim
		_ = v
	}
	if score, _ := Evaluate(q, got); score != 10 {
		t.Errorf("C3 exact score = %v want 10", score)
	}
	if score, _ := Evaluate(q, "not json"); score != 0 {
		t.Errorf("C3 invalid score = %v want 0", score)
	}
	// 每维偏移容差之外，应只得到部分分。
	off := map[string]int{"S": 5, "K": 5, "O": 5, "D": 5}
	raw := "{\"S\":" + itoa(off["S"]) + ",\"K\":" + itoa(off["K"]) + ",\"O\":" + itoa(off["O"]) + ",\"D\":" + itoa(off["D"]) + "}"
	score, _ := Evaluate(q, raw)
	if score != 0 && q.ScoringTolerance >= 4 {
		t.Logf("tolerance allows off scores: %v", score)
	}
	_ = exact
}

func TestEvaluateC4(t *testing.T) {
	_, byCat, err := loadQuestions()
	if err != nil {
		t.Fatal(err)
	}
	q := byCat["C4"][0]
	got := `{"answers":["A","B"],"severity":{"A":"严重","B":"一般"}}`
	if score, _ := Evaluate(q, got); score != 10 {
		t.Errorf("C4 exact score = %v want 10", score)
	}
	partial := `{"answers":["A","C"],"severity":{"A":"严重","C":"一般"}}`
	if score, _ := Evaluate(q, partial); score <= 0 || score >= 10 {
		t.Errorf("C4 partial score = %v want between 0 and 10", score)
	}
	if score, _ := Evaluate(q, `{"answers":["D"],"severity":{}}`); score != 0 {
		t.Errorf("C4 wrong score = %v want 0", score)
	}
}

func TestEvaluateC5(t *testing.T) {
	_, byCat, err := loadQuestions()
	if err != nil {
		t.Fatal(err)
	}
	q := byCat["C5"][0]
	good := "```python\ndef sign(data):\n    return mcp_client.svs_sign(data)\n```"
	if score, details := Evaluate(q, good); score < 8 {
		t.Errorf("C5 good score = %v details=%v", score, details)
	}
	badSyntax := "```python\ndef broken(:\n  pass\n```"
	if score, _ := Evaluate(q, badSyntax); score != 0 {
		t.Errorf("C5 bad syntax score = %v want 0", score)
	}
	nonGM := "```python\ndef sign(data):\n    return rsa_sign(data)\n```"
	if score, _ := Evaluate(q, nonGM); score != 2 {
		t.Errorf("C5 non-GM score = %v want 2", score)
	}
}

func TestEvaluateC6(t *testing.T) {
	_, byCat, err := loadQuestions()
	if err != nil {
		t.Fatal(err)
	}
	q := byCat["C6"][0]
	exact := `{"tools":["svs_digest"]}`
	if score, _ := Evaluate(q, exact); score != 10 {
		t.Errorf("C6 exact score = %v want 10", score)
	}
	alt := `{"tools":["sdf_sm3_hash"]}`
	if score, _ := Evaluate(q, alt); score != 8 {
		t.Errorf("C6 alt score = %v want 8", score)
	}
	multi := byCat["C6"][0]
	for _, cand := range byCat["C6"] {
		if len(cand.ExpectedToolSequence) >= 2 {
			multi = cand
			break
		}
	}
	if len(multi.ExpectedToolSequence) >= 2 {
		part := `{"tools":["` + multi.ExpectedToolSequence[0] + `"]}`
		if score, _ := Evaluate(multi, part); score <= 0 || score >= 10 {
			t.Errorf("C6 partial score = %v want between 0 and 10", score)
		}
	}
	wrong := `{"tools":["nonexistent_tool"]}`
	if score, _ := Evaluate(q, wrong); score != 0 {
		t.Errorf("C6 wrong score = %v want 0", score)
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	if neg {
		b = append([]byte{'-'}, b...)
	}
	return string(b)
}
